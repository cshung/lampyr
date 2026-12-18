// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package sharedhome

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

const (
	// grantSuffix names the files fiberd reads as grants, and the Secret's
	// keys that hold one: <CapacityGrant UID>.jwt.
	grantSuffix = ".jwt"
	// partialPrefix names a grant still being written, which fiberd skips
	// for want of the suffix.
	partialPrefix = ".partial-"
	// readyMarker tells a sidecar that restarts that its Pod has taken
	// over already. fiberd skips it for want of the suffix.
	readyMarker = ".ready"

	// resyncEvery ends a watch, so the Secret is read afresh.
	resyncEvery = 5 * time.Minute
	getTimeout  = 10 * time.Second
	// rewatchAfter is the wait after a watch ends, doubled up to
	// maxRewatchAfter while the API server fails.
	rewatchAfter    = time.Second
	maxRewatchAfter = 5 * time.Second

	// checkEvery is how often the grants are checked for being warm, and
	// so how late the Pod may be ready.
	checkEvery = 2 * time.Second
	// firstRetry is how long fiberd has to warm a delivered grant before
	// it is delivered again, and maxRetry what that doubles up to. A
	// retry of a grant still warming does nothing; one of a grant whose
	// template is broken pulls it again, with other grants behind it.
	firstRetry = 5 * time.Second
	maxRetry   = time.Minute
	// renewEvery is how often a warm grant is delivered again. If fiberd
	// could not verify a renewed grant, the old lease keeps it warm, so
	// nothing shows that until the lease ends. fiberd-k8s-controller renews
	// a grant half an hour before that. fiberd only looks at one it has.
	renewEvery = 10 * time.Minute
	// unheardFor is how long the router may go without hearing from another
	// Pod before this one stops waiting to learn what it serves. The router
	// is who would send it requests, so such a Pod serves none.
	unheardFor = 15 * time.Second
)

var secretResource = corev1.SchemeGroupVersion.WithResource("secrets")

// Mirror keeps the grants of one Secret as files for a shared Home's
// fiberd. A Secret volume would too, but the kubelet refreshes one up to
// two minutes late. And fiberd tries each grant file once, so Mirror also
// delivers again a grant that fiberd does not hold warm.
type Mirror struct {
	API             dynamic.Interface
	Namespace, Name string
	// Dir is fiberd's -grants-dir, which the Mirror alone writes.
	Dir string
	// Address is this Pod's, which tells its fiberd in Warm's answer.
	Address string
	// Warm asks which of the grants uids each Pod of the Home holds warm.
	// An error means that is not known, and then nothing is retried.
	Warm func(ctx context.Context, uids ...string) (Warm, error)
	// ReadyAfter is how long after its first read of the Secret Ready
	// waits for the grants that are still cold.
	ReadyAfter time.Duration

	mu      sync.Mutex
	retries map[string]retry
	// read is when the Secret was first read.
	read time.Time
	// waiting is why the Pod is not ready, and ready that it is, for good.
	waiting error
	ready   bool
	// unheard is since when the router has not heard from each of the other
	// Pods it knows and does not hear from.
	unheard map[string]time.Time
}

// retry is when a grant is next delivered again if it is not warm by
// then, the wait that led there, and when it was last delivered.
type retry struct {
	at        time.Time
	wait      time.Duration
	delivered time.Time
}

// Ready reports why this Pod should not take over from the Home's other
// Pods yet, or nil once it may. A rollout deletes the old Pod when the new
// one is Ready, which fiberd alone says after its first warm template, and
// every Revision still cold there would stop being served. So the Pod is
// ready once its fiberd holds warm each grant that another Pod does.
//
// A grant that no Pod holds warm is not waited for. Nothing is lost with
// it, and callers are only sent to Pods that are Ready, so a Home left with
// one Pod would keep every Revision waiting for the slowest.
//
// After ReadyAfter it is ready regardless, as one template that no longer
// warms must not keep the Home from ever being replaced. Revisions then still
// cold are not served until a retry warms them. Being ready is for good: it
// is about the rollout, and a grant that goes cold later is its Revision's
// own condition.
func (m *Mirror) Ready() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready && m.waiting == nil {
		return errors.New("the grants have not been checked yet")
	}
	return m.waiting
}

// Run mirrors until ctx ends. The files outlive it, as they do an API
// server that does not answer: fiberd goes on serving what it was given.
func (m *Mirror) Run(ctx context.Context) {
	if _, err := os.Stat(filepath.Join(m.Dir, readyMarker)); err == nil {
		m.mu.Lock()
		m.waiting, m.ready = nil, true
		m.mu.Unlock()
	}
	var retrying sync.WaitGroup
	defer retrying.Wait()
	retrying.Go(func() {
		tick := time.NewTicker(checkEvery)
		defer tick.Stop()
		lastErr := ""
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				message := ""
				if err := m.check(ctx, now); err != nil && ctx.Err() == nil {
					message = err.Error()
				}
				if message != lastErr && message != "" {
					log.Printf("check for grants that are not warm: %s", message)
				}
				lastErr = message
			}
		}
	})
	wait := rewatchAfter
	for {
		err := m.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("mirror Secret %s/%s: %v", m.Namespace, m.Name, err)
		} else {
			wait = rewatchAfter
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err != nil {
			wait = min(2*wait, maxRewatchAfter)
		}
	}
}

// follow reads the Secret, then applies each change to it until the watch
// ends. Reading first is what catches up with changes made while there was
// no watch, removals included.
func (m *Mirror) follow(ctx context.Context) error {
	secrets := m.API.Resource(secretResource).Namespace(m.Namespace)
	getCtx, cancel := context.WithTimeout(ctx, getTimeout)
	current, err := secrets.Get(getCtx, m.Name, metav1.GetOptions{})
	cancel()
	if err != nil {
		return err
	}
	if err := m.apply(current); err != nil {
		return err
	}
	seconds := int64(resyncEvery / time.Second)
	changes, err := secrets.Watch(ctx, metav1.ListOptions{
		// RBAC allows the one Secret by name, which a watch is held to by
		// this selector.
		FieldSelector:   fields.OneTermEqualSelector("metadata.name", m.Name).String(),
		ResourceVersion: current.GetResourceVersion(),
		TimeoutSeconds:  &seconds,
	})
	if err != nil {
		return err
	}
	defer changes.Stop()
	for {
		var change watch.Event
		var open bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case change, open = <-changes.ResultChan():
		}
		if !open {
			return nil
		}
		switch change.Type {
		case watch.Added, watch.Modified:
			secret, ok := change.Object.(*unstructured.Unstructured)
			if !ok {
				return fmt.Errorf("watch sent a %T", change.Object)
			}
			if err := m.apply(secret); err != nil {
				return err
			}
		case watch.Deleted:
			// No grant was taken back, so the files stay, as they would in
			// a Secret volume.
			return errors.New("the Secret was deleted; keeping its grants")
		case watch.Error:
			return apierrors.FromObject(change.Object)
		}
	}
}

// apply makes Dir hold the Secret's grants and no others. A grant already
// there with the same bytes is left alone, as fiberd takes any rewrite for
// a new delivery.
func (m *Mirror) apply(object *unstructured.Unstructured) error {
	var secret corev1.Secret
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, &secret); err != nil {
		return fmt.Errorf("decode the Secret: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := os.ReadDir(m.Dir)
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		name := entry.Name()
		if _, wanted := secret.Data[name]; wanted && isGrant(name) {
			continue
		}
		if !isGrant(name) && !strings.HasPrefix(name, partialPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(m.Dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, err)
			continue
		}
		delete(m.retries, name)
		if isGrant(name) {
			log.Printf("removed grant %s", name)
		}
	}
	for name, token := range secret.Data {
		if !isGrant(name) {
			continue
		}
		held, err := os.ReadFile(filepath.Join(m.Dir, name))
		if err == nil && bytes.Equal(held, token) {
			m.expect(name)
			continue
		}
		if err := writeGrant(m.Dir, name, token); err != nil {
			failures = append(failures, err)
			continue
		}
		delete(m.retries, name)
		m.expect(name)
		log.Printf("wrote grant %s", name)
	}
	if len(failures) == 0 && m.read.IsZero() {
		m.read = time.Now()
	}
	return errors.Join(failures...)
}

func isGrant(name string) bool {
	return filepath.Ext(name) == grantSuffix && filepath.Base(name) == name
}

// expect starts the wait for a grant to be warm, unless it has one.
// m.mu must be held.
func (m *Mirror) expect(name string) {
	if _, waiting := m.retries[name]; waiting {
		return
	}
	if m.retries == nil {
		m.retries = map[string]retry{}
	}
	now := time.Now()
	m.retries[name] = retry{at: now.Add(firstRetry), wait: firstRetry, delivered: now}
}

// writeGrant puts token at name in one step, so fiberd, which may read at
// any moment, never finds part of one.
func writeGrant(dir, name string, token []byte) (err error) {
	// CreateTemp makes the file 0600.
	partial, err := os.CreateTemp(dir, partialPrefix)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(partial.Name())
		}
	}()
	_, err = partial.Write(token)
	if err = errors.Join(err, partial.Close()); err != nil {
		return err
	}
	return os.Rename(partial.Name(), filepath.Join(dir, name))
}

// check asks which grants are warm, delivers again those that are due for
// it, and settles whether the Pod is ready.
func (m *Mirror) check(ctx context.Context, now time.Time) error {
	m.mu.Lock()
	uids := make([]string, 0, len(m.retries))
	for name := range m.retries {
		uids = append(uids, strings.TrimSuffix(name, grantSuffix))
	}
	m.mu.Unlock()
	var warm Warm
	var err error
	if len(uids) != 0 {
		if warm, err = m.Warm(ctx, uids...); err == nil && warm.Homes[m.Address] == nil {
			err = fmt.Errorf("the fiber-router does not hear from this Pod, %s", m.Address)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		err = m.retryCold(warm.Homes[m.Address], now)
	}
	for name := range m.retries {
		if !slices.Contains(uids, strings.TrimSuffix(name, grantSuffix)) {
			// The answer does not cover a grant written meanwhile.
			return err
		}
	}
	m.settle(warm, err, now)
	return err
}

// settle decides Ready from the router's answer, or from the error in its
// place. m.mu must be held.
func (m *Mirror) settle(warm Warm, err error, now time.Time) {
	if m.ready {
		return
	}
	if m.read.IsZero() {
		m.waiting = errors.New("the grants Secret has not been read yet")
		return
	}
	waiting := err
	if err == nil {
		waiting = m.behind(warm, now)
	} else {
		m.unheard = nil
	}
	if waiting != nil && now.Sub(m.read) >= m.ReadyAfter {
		log.Printf("ready after %s all the same: %v", m.ReadyAfter, waiting)
		waiting = nil
	}
	m.waiting, m.ready = waiting, waiting == nil
	if m.ready {
		// Without it a restart would have the Pod wait again, unready, for
		// a router or an API server that may be down.
		if err := os.WriteFile(filepath.Join(m.Dir, readyMarker), nil, 0o600); err != nil {
			log.Printf("a restart of this container will wait to be ready again: %v", err)
		}
	}
}

// behind is what the Home would lose were its other Pods deleted now, or
// nil. m.mu must be held.
func (m *Mirror) behind(warm Warm, now time.Time) error {
	var cold []string
	for name := range m.retries {
		uid := strings.TrimSuffix(name, grantSuffix)
		if warm.Anywhere(uid) && !slices.Contains(warm.Homes[m.Address], uid) {
			cold = append(cold, uid)
		}
	}
	unheard := map[string]time.Time{}
	var awaited []string
	for _, address := range warm.Unheard {
		since, known := m.unheard[address]
		if !known {
			since = now
		}
		unheard[address] = since
		if now.Sub(since) < unheardFor {
			awaited = append(awaited, address)
		}
	}
	m.unheard = unheard
	switch {
	case len(cold) != 0:
		slices.Sort(cold)
		return fmt.Errorf("another Pod serves these grants and this one does not yet: %s", strings.Join(cold, ", "))
	case len(awaited) != 0:
		return fmt.Errorf("the fiber-router does not hear from %s, which may serve grants", strings.Join(awaited, ", "))
	}
	return nil
}

// retryCold delivers again each grant that has had its wait and is not in
// warm, and now and then one that is. fiberd takes a file whose modification
// time changed for a new delivery, verifies it and warms it as it did not the
// first time. m.mu must be held.
func (m *Mirror) retryCold(warm []string, now time.Time) error {
	var failures []error
	for name, due := range m.retries {
		isWarm := slices.Contains(warm, strings.TrimSuffix(name, grantSuffix))
		if isWarm {
			due.at, due.wait = now.Add(firstRetry), firstRetry
			m.retries[name] = due
		}
		if isWarm && now.Sub(due.delivered) < renewEvery || !isWarm && now.Before(due.at) {
			continue
		}
		if err := os.Chtimes(filepath.Join(m.Dir, name), time.Time{}, now); err != nil {
			failures = append(failures, err)
			continue
		}
		due.delivered = now
		if !isWarm {
			due.wait = min(2*due.wait, maxRetry)
			due.at = now.Add(due.wait)
			log.Printf("grant %s is not warm; delivered it again, next in %s", name, due.wait)
		}
		m.retries[name] = due
	}
	return errors.Join(failures...)
}
