"""Local manual provisioning policy and operator view. All plan text is untrusted."""
import json
import re
from shutil import get_terminal_size
from textwrap import fill

from exchange import require, show


def language(config):
    language = getattr(config, "authority", {}).get("operator_language", "en")
    require(language in ("it", "en"), "Choose it or en for operator_language.")
    return language


def context(config):
    """This terminal implements both roles directly."""
    settings = getattr(config, "authority", {})
    for role in ("approval", "provisioning"):
        require(settings.get(role, "manual") == "manual",
                f"This terminal supports manual {role} only. Delegation requires a trusted delegate.")
    return {"approval": {"mode": "manual"},
            "provisioning": {"mode": "manual", "language": language(config)}}


def guidance_error(plan):
    """Report the first missing manual field. The broker checks the wire shape."""
    if not isinstance(plan, dict) or not all(k in plan for k in ("apply", "verify", "revoke")):
        return None  # The broker rejects this plan for either mode.
    if not isinstance(plan.get("review"), list) or not plan["review"]:
        return "plan.review needs at least one read-only preapproval check."
    for phase in ("review", "apply", "verify", "inspect", "revoke"):
        if phase not in plan:
            continue
        items = [plan[phase]] if phase == "inspect" else plan[phase]
        if not isinstance(items, list):
            continue
        for index, step in enumerate(items):
            if not isinstance(step, dict):
                continue
            path = f"plan.{phase}" + ("" if phase == "inspect" else f"[{index}]") + ".manual"
            guide = step.get("manual")
            fields = ("where", "instruction", "expected")
            if not isinstance(guide, dict):
                return f"{path} requires where, instruction and expected."
            for field in fields:
                value = guide.get(field)
                if not isinstance(value, str) or not value.strip() or not value.isprintable():
                    return f"{path}.{field} requires a nonblank printable line."
            if set(guide) != set(fields):
                return f"{path} accepts only where, instruction and expected."
            if "command" in step:
                issue = command_error(step["command"], guide["instruction"])
                if issue:
                    return f"{path.removesuffix('.manual')}.command {issue}"
    return None


# A plan without a declaration leaves every guarantee with the service.
SERVICE = dict(expiry="service", verification="service", removal="service")
PLACEHOLDER = re.compile(r"<[A-Z][A-Z0-9_]{0,63}>")
# Printable ASCII without the characters that chain, substitute, redirect or escape in common shells.
COMMAND = re.compile(r"""(?:[ "#%'-:=?-\[\]-_a-{}~]|<[A-Z][A-Z0-9_]{0,63}>)+""")


def command_error(command, instruction):
    """Name what an agent must correct. The broker applies the same rule to the wire."""
    if (not isinstance(command, str) or command.strip() != command or len(command) > 2048
            or not COMMAND.fullmatch(command)):
        return ("must be one program invocation on a single line of printable ASCII, without "
                "; & | ` $ \\ ! or redirection. Write a value known only during the procedure as <NAME>.")
    for name in PLACEHOLDER.findall(command):
        if name not in instruction:
            return f"uses {name}. Say in manual.instruction where that value comes from."
    return None


def enforcement(parameters):
    return parameters.get("enforcement", SERVICE)


def _value(value):
    """Preserve exact native values while escaping controls and direction overrides."""
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in raw)


def _text(value):
    """Keep normal text readable and quote ambiguous or non-printable values."""
    return value if value.isprintable() and value.strip() == value and value else _value(value)


def _command(value):
    """Show a checked command as it is. Quote anything else, so it cannot be pasted."""
    plain = isinstance(value, str) and value.isascii() and value.isprintable() and value.strip() == value
    return value if plain and value else _value(value)


class Guide:
    def __init__(self, config, plan, placed=SERVICE):
        self.language = language(config)
        self.plan = plan
        self.placed = placed
        self.width = max(60, min(112, get_terminal_size().columns))

    def text(self, it, en):
        return it if self.language == "it" else en

    def line(self, label, value):
        print(fill(value, self.width, initial_indent=f"    {label:<12} ",
                   subsequent_indent=" " * 17, break_long_words=False, break_on_hyphens=False))

    def rights(self, rights):
        for number, permission in enumerate(rights, 1):
            print(f"  [{number}]", _text(permission["action"]), "→", _text(permission["resource"]))
            if "constraints" in permission:
                self.line(self.text("Vincoli", "Constraints"), _value(permission["constraints"]))

    def steps(self, phase):
        titles = {
            "review": ("Controlli preliminari", "Preapproval checks"),
            "apply": ("Concessione dei permessi", "Apply permissions"),
            "verify": ("Verifica dei permessi effettivi", "Verify effective permissions"),
            "inspect": ("Ispezione temporanea", "Temporary inspection"),
            "revoke": ("Revoca e controllo della rimozione", "Revoke and confirm removal"),
        }
        steps = self.plan[phase]
        if phase == "inspect":
            steps = [steps]
        print(f"\n{self.text(*titles[phase])} · {phase}")
        for n, step in enumerate(steps, 1):
            guide = step["manual"]
            self.line(f"{n}. {self.text('Dove', 'Where')}", guide["where"])
            self.line(self.text("Cosa fare", "Action"), guide["instruction"])
            self.line(self.text("Risultato", "Expected"), guide["expected"])
            if "command" in step:
                # One unwrapped line. A copied command never carries a line break into a shell.
                command = _command(step["command"])
                print(f"    {self.text('Comando', 'Command'):<12} {command}")
                names = sorted(set(PLACEHOLDER.findall(command)))
                if names:
                    self.line(self.text("Sostituisci", "Replace"), " ".join(names) + self.text(
                        " prima di eseguire. Le istruzioni dicono da dove viene ogni valore.",
                        " before running. The instruction says where each value comes from."))
            self.line(self.text("Operazione", "Operation"), _text(step["operation"]))
            for name, value in step.get("parameters", {}).items():
                self.line(self.text("Parametro", "Parameter"), f"{_value(name)} = {_value(value)}")
            self.line(self.text("Fonte", "Reference"), _text(step["reference"]))
            if n < len(steps):
                print()

    def limits(self):
        """Say what the service will not do itself and who stands in for it."""
        t = self.text
        notes = dict(
            expiry=(t("Scadenza", "Expiry"), t(
                "Il servizio non fa scadere da solo questo accesso. Alla scadenza approvata l’host ne blocca "
                "l’uso e avvia la revoca. Chi conserva una copia della credenziale può usarla finché il "
                "servizio non la elimina.",
                "The service will not end this access by itself. At the approved deadline the host stops its "
                "use and starts revocation. Anyone keeping a copy of the credential can use it until the "
                "service deletes it.")),
            verification=(t("Verifica", "Verification"), t(
                "Il servizio non mostra i diritti effettivi. Si controlla solo ciò che le prove elencate "
                "esercitano. Ogni altro diritto resta sconosciuto.",
                "The service shows no effective rights. Only what the listed probes exercise is checked. "
                "Every other right stays unknown.")),
            removal=(t("Rimozione", "Removal"), t(
                "Il servizio non conferma da solo la rimozione. L’host sospende l’uso. La rimozione va "
                "chiesta a chi gestisce il servizio e resta non confermata finché non la osservi.",
                "The service will not confirm removal by itself. The host suspends use. Removal is requested "
                "from the service's operator and stays unconfirmed until you observe it.")))
        held = [notes[name] for name in notes if self.placed[name] == "host"]
        if not held:
            return
        print(t("\n──── Garanzie che il servizio non dà · le tiene l’host ────",
                "\n──── Guarantees the service does not give · held by the host ────"))
        for label, note in held:
            self.line(label, note)
        self.line(t("Custodia", "Custody"), t(
            "Questo terminale non conserva credenziali. Tienine una sola copia in un archivio protetto, "
            "fuori dalla chat e dai file di progetto.",
            "This terminal stores no credential. Keep a single copy in a protected store, outside the chat "
            "and project files."))

    def preview(self, request, evidence, target, rights, pinned_read, auth_label):
        t = self.text
        ttl = request["integration"]["method"]["parameters"]["ttl_seconds"]
        print("\n──── Authority ·", t("revisione manuale", "manual review"), "────")
        self.line(t("Scopo", "Purpose"), _text(request["goal"]))
        print(request["id"], "/", request["phase"], "/", ttl, t("secondi massimi", "seconds maximum"))
        print("Subject     ", request["subject"])
        print(t("Servizio    ", "Service     "), _text(target["service"]))
        print("Account     ", _text(target["account"]))
        print(t("Identità    ", "Principal   "), _text(target["principal"]))
        print(t("Autenticazione", "Authentication"), auth_label)
        self.rights(rights)
        for ref in request["integration"]["evidence"]:
            show(f"  {_value(ref)}  {evidence[ref]}")
        print(t("\nPrima di APPROVE esegui solo i controlli in lettura. Usa la tua sessione autorizzata.",
                "\nBefore APPROVE perform only read-only checks in your own authorized session."))
        print(t("Verifica le indicazioni dell’Agent. Leggi ogni comando proposto e confrontalo con "
                "l’operazione e la fonte prima di eseguirlo nella tua sessione. Non aprire link suggeriti.",
                "Check the agent's guidance independently. Read each proposed command against its operation "
                "and source before running it in your own session. Never follow supplied links."))
        self.limits()
        self.steps("review")
        print(t("\n──── Anteprima · attendi l’approvazione prima di procedere ────",
                "\n──── Preview · wait for approval before proceeding ────"))
        for phase in ("apply", "verify", "inspect", "revoke"):
            if phase in self.plan:
                self.steps(phase)
        if "inspect" in self.plan:
            print(t("L’host farà la lettura con l’identità temporanea. Verifica la destinazione e il metodo.",
                    "The host uses the temporary identity for this read. Check the destination and method.")
                  if pinned_read else
                  t("La lettura sarà manuale con l’identità temporanea dopo la verifica.",
                    "Perform the read manually under the temporary identity after verification."))
        print(f"\n{request['id']}  ·  {request['phase']}  ·  {ttl} s  ·  "
              f"{_value(target['account'])}  →  {_value(target['principal'])}")
        self.rights(rights)
        print(t("Conferma mandato, account, identità dedicata, ambito, scadenza e revoca.",
                "Confirm mandate, account, dedicated identity, scope, expiry and rollback."))
        print(t("Verifica il metodo e l’eventuale header nel provider. Se differiscono, fermati.",
                "Verify the method and any header at the provider. Stop on any discrepancy."), auth_label)
        if "host" in self.placed.values():
            print(t("Approvando accetti anche le garanzie che il servizio non dà, elencate sopra.",
                    "By approving you also accept the guarantees the service does not give, listed above."))
        print(t("APPROVE avvia la procedura manuale. CLARIFY chiede istruzioni più precise all’agente.",
                "APPROVE starts manual provisioning. CLARIFY asks the agent for clearer instructions."))
        print(t("UNBOUND se ti manca il mandato. Invio per negare.",
                "UNBOUND if you lack authority. Return to deny."))
