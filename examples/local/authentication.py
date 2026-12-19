"""Draft-01 authentication for provider plans and bound build inspections.

Only the public description may enter the agent context or the plan. The
operator chooses the route, header and key material independently of the plan.
"""
from dataclasses import dataclass

from exchange import require
import provider
import ssh_provider


SSH = provider.SSH_METHOD
METHODS = (*provider.HTTPS_METHODS, SSH)


def token_method(header):
    if header == "Bearer":
        return dict(method="http.bearer")
    require(header in provider.API_KEY_HEADERS, "Unknown token header.")
    return dict(method="http.api_key", header=header)


def trial_method(method):
    """Only a one-use HTTPS token read may authenticate in the local trials."""
    if method["profile"] == "urn:oasi:trial:once:v1" and method["parameters"].get("auth") == "token":
        auth = method.get("authentication")
        provider.authentication_label(auth)
        require(auth["method"] in ("http.bearer", "http.api_key"),
                "A token read requires Bearer or API key authentication.")
        return auth
    require("authentication" not in method, "This operation does not accept authentication.")
    return None


def options(parser):
    group = parser.add_argument_group("Authenticated build inspection (v1)")
    group.add_argument("--auth-method", choices=METHODS, help="Requires --auth-origin and a bound target")
    group.add_argument("--auth-origin", help="Exact trusted HTTPS or SSH origin, default port")
    group.add_argument("--auth-target", nargs=3, metavar=("SERVICE", "ACCOUNT", "PRINCIPAL"),
                       help="Bind this inspection only. Defaults to the sole --target when given.")
    group.add_argument("--api-key-header", choices=provider.API_KEY_HEADERS)
    group.add_argument("--identity-file", help="Dedicated owner-only SSH or TLS private key file")
    group.add_argument("--client-cert", help="TLS client certificate chain in PEM format")
    group.add_argument("--ssh-host-key", help="Independently verified Ed25519 host public key file")
    group.add_argument("--ssh-path", help="One absolute path to a JSON metadata file on the SFTP server")


def configure(args):
    method = args.auth_method
    fields = {name for name in ("auth_origin", "api_key_header", "identity_file", "client_cert",
                                "ssh_host_key", "ssh_path") if getattr(args, name) is not None}
    if not method:
        require(not fields and not args.auth_target, "Authentication options require --auth-method.")
        require(bool(args.token_origin) == bool(args.header), "Use --token-origin and --header together.")
        return None
    require(args.token_origin is None and args.header is None,
            "Do not combine --auth-method with --token-origin or --header.")
    target = args.auth_target or (args.target[0] if len(args.target) == 1 else None)
    require(target and all(v.isprintable() and v.strip() == v and v for v in target)
            and (not args.target or target in args.target),
            "Use --auth-target SERVICE ACCOUNT PRINCIPAL within any configured --target restrictions.")
    extra = {"http.api_key": {"api_key_header"},
             "tls.client_certificate": {"client_cert", "identity_file"},
             SSH: {"identity_file", "ssh_host_key", "ssh_path"}}
    required = {"auth_origin"} | extra.get(method, set())
    require(method in METHODS and fields == required and all(getattr(args, k).strip() for k in fields),
            f"Expected exactly these authentication options for {method}: "
            + ", ".join("--" + k.replace("_", "-") for k in sorted(required)))
    route = Inspection(method=method, origin=args.auth_origin, target=tuple(target),
                       api_key_header=args.api_key_header, cert_file=args.client_cert,
                       key_file=args.identity_file, host_key_file=args.ssh_host_key, path=args.ssh_path)
    if method == SSH:
        try:
            import paramiko  # noqa: F401 - optional transport must be available before advertising it
        except ImportError:
            raise ValueError("Install examples/local/requirements-ssh.txt to enable SSH.") from None
        ssh_provider.validate(route.origin, route.path, ["id"], **route.ssh_options())
    else:
        provider.domain(route.origin)
    return route


@dataclass(frozen=True, repr=False)
class Inspection:
    method: str
    origin: str
    target: tuple[str, str, str]
    api_key_header: str | None
    cert_file: str | None
    key_file: str | None
    host_key_file: str | None
    path: str | None

    def recipient(self):
        service, account, principal = self.target
        return dict(service=service, account=account, principal=principal)

    def describe(self):
        auth = dict(method=self.method)
        if self.method == "http.api_key":
            auth["header"] = self.api_key_header
        description = dict(version="v1", operation="GET", origin=self.origin, authentication=auth,
                           target=self.recipient())
        if self.method == SSH:
            description.update(operation="SFTP_READ", path=self.path)
        return description

    def ssh_options(self):
        return dict(username=self.target[2], key_file=self.key_file,
                    host_key_file=self.host_key_file, allowed_path=self.path)

    def prepare(self, step, auth):
        """Check exact plan inputs before review. Defer all I/O to redemption."""
        args = step.get("parameters", {})
        advertised = self.describe()
        require(step["operation"] == advertised["operation"]
                and set(args) == {"origin", "path", "select"}
                and args["origin"] == self.origin
                and auth == advertised["authentication"],
                "Use the advertised inspection operation, origin and authentication exactly.")
        path, select = args["path"], args["select"]
        if self.method == SSH:
            ssh_provider.validate(self.origin, path, select, **self.ssh_options())

            def fetch(check):
                check()
                return ssh_provider.read(self.origin, path, select, **self.ssh_options(), before_request=check)
        else:
            query = dict(path=path, select=select, auth=self.method)
            provider.validate(self.origin, query, methods=provider.HTTPS_METHODS)
            header = "Bearer" if self.method == "http.bearer" else self.api_key_header

            def fetch(check):
                return provider.prepare(self.origin, query, self.origin, header, before_request=check,
                                        cert_file=self.cert_file, key_file=self.key_file)()
        return fetch
