import base64
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import time


AKS_SERVER_ID = "6dae42f8-4368-4678-94ff-3960e28e3630"
AKS_RBAC_CLUSTER_ADMIN_ROLE = "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b"


@contextmanager
def azure_cli_lock(call):
    call("auth.lock", None)
    try:
        yield
    finally:
        call("auth.unlock", None)


def run_azure(args, bounded_run, call):
    command = ["/bin/az", *args, "--only-show-errors", "--output", "json"]
    options = {
        "timeout": 120,
        "stdout_limit": 8 * 1024 * 1024,
        "stderr_limit": 1024 * 1024,
    }
    if args[:2] == ("bicep", "build"):
        return bounded_run(command, **options)
    with azure_cli_lock(call):
        return bounded_run(command, **options)


def managed_entra(config, fail):
    value = config.get("managedEntra", False)
    if type(value) is not bool:
        fail("invalid-config", "managedEntra must be a boolean")
    return value


def normalize_context(config, context, fail):
    generated = config.get("current-context")
    if generated == context:
        return
    contexts = config.get("contexts", [])
    matching = [item for item in contexts if item.get("name") == generated]
    if len(matching) != 1 or any(item.get("name") == context for item in contexts):
        fail("invalid-connection", "Azure returned an unexpected kubeconfig context")
    matching[0]["name"] = context
    config["current-context"] = context


def connect(request, settings, cluster, owned, az, fail):
    parameters, saved = settings(request, teardown=True)
    if saved.get("legacyManagedEntra"):
        fail(
            "infrastructure-upgrade-required",
            "This installation predates managedEntra; update its Azure source before reconnecting",
        )
    current = cluster(parameters)
    if not current:
        fail("not-found", "The AKS cluster does not exist")
    owned(current, request, "AKS cluster")
    context = request["config"].get("context", f"aks-{parameters['clusterName']}")
    with tempfile.TemporaryDirectory(prefix=".lampyr-connection-", dir=".") as temporary:
        path = Path(temporary) / "kubeconfig"
        arguments = [
            "aks", "get-credentials", "--subscription", parameters["subscriptionId"],
            "--resource-group", parameters["resourceGroupName"], "--name", parameters["clusterName"],
            "--context", context, "--file", str(path),
        ]
        if parameters.get("managedEntra", False):
            arguments += ["--format", "exec"]
        az(*arguments)
        import yaml
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
    normalize_context(config, context, fail)
    connection_credentials(config, parameters.get("managedEntra", False), fail)
    return config


def token_claim(token, name, guid, fail):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        document = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError, json.JSONDecodeError):
        fail("authentication-failed", "Azure CLI returned an invalid access token")
    claim = document.get(name)
    if not guid(claim):
        fail("authentication-failed", f"Azure access token has no valid {name} claim")
    return claim


def connection_credentials(config, entra, fail):
    if len(config.get("users", [])) != 1:
        fail("invalid-connection", "AKS did not return exactly one credential")
    user = config["users"][0]["user"]
    if entra:
        if user.keys() != {"exec"} or not isinstance(user["exec"], dict):
            fail("invalid-connection", "AKS did not return Microsoft Entra exec credentials")
        command = user["exec"].get("command", "")
        args = user["exec"].get("args", [])
        if (
            Path(command).name != "kubelogin"
            or not isinstance(args, list)
            or "--server-id" not in args
        ):
            fail("invalid-connection", "AKS returned unsupported Microsoft Entra credentials")
        index = args.index("--server-id")
        if index + 1 >= len(args) or args[index + 1] != AKS_SERVER_ID:
            fail("invalid-connection", "AKS returned an unexpected Microsoft Entra audience")
    elif user.get("client-certificate-data") and user.get("client-key-data"):
        unknown = user.keys() - {"client-certificate-data", "client-key-data", "token"}
        if unknown:
            fail(
                "invalid-connection",
                "AKS returned unsupported credential fields: " + ", ".join(sorted(unknown)),
            )
        user.pop("token", None)
    else:
        fail("invalid-connection", "AKS did not return embedded client certificate credentials")


def credential(request, settings, authenticate, run, fail):
    parameters, saved = settings(request, teardown=True)
    if not parameters.get("managedEntra", False):
        fail("invalid-operation", "This AKS installation does not use managed Entra")
    identity = authenticate(request, saved["auth"], allow_login=False)
    token = run(
        "account",
        "get-access-token",
        "--subscription",
        identity["subscriptionId"],
        "--resource",
        AKS_SERVER_ID,
    )
    if token.returncode:
        fail("authentication-failed", token.stderr.strip())
    document = json.loads(token.stdout)
    access_token = document.get("accessToken")
    expires_on = document.get("expires_on")
    if not isinstance(access_token, str) or not access_token:
        fail("authentication-failed", "Azure CLI returned no AKS access token")
    try:
        expiration = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(expires_on)))
    except (TypeError, ValueError, OverflowError):
        fail("authentication-failed", "Azure CLI returned no AKS token expiration")
    return {
        "apiVersion": "client.authentication.k8s.io/v1",
        "kind": "ExecCredential",
        "status": {"expirationTimestamp": expiration, "token": access_token},
    }
