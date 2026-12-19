"""One agent-authored plan, reviewed and provisioned in the operator's own tools.

Provider operations are data. The host may perform a single independently
pinned HTTPS or SFTP metadata read after a verified build grant.
"""
from datetime import datetime, timezone
import json
import os
from tempfile import NamedTemporaryFile
import time

import authentication
import channel
import manual
from exchange import Installation, ProviderPlan, parse, require, show
import provider

PROFILE = "urn:oasi:provisioning-plan:v1"
TARGET = ("service", "account", "principal")


def expand(item, subject):
    """Expand CLI input without inferring any right, identity or operation."""
    require(item.get("subject", subject) == subject, "The subject is assigned by the host.")
    if "kind" in item:
        # Local profiles can bind the subject out of band. A complete
        # wire plan, unlike compact input, must carry the explicit field.
        integration = item.get("integration")
        method = integration.get("method") if isinstance(integration, dict) else None
        if isinstance(method, dict) and method.get("profile") == PROFILE:
            require("subject" in item, "A full plan must specify the subject from ./oasi context.")
        return dict(item, subject=subject)
    item = dict(item)
    item.pop("subject", None)
    declared = {"enforcement"} & item.keys()
    require(set(item) - declared == {"id", "service", "goal", "phase", "account", "principal",
                                     "authentication", "ttl_seconds", "plan", "permissions", "evidence"},
            "Supply one complete provisioning plan. Read ./oasi context.")
    params = {k: item[k] for k in ("account", "principal", "ttl_seconds", *declared, "plan")}
    return dict(version="draft-01", kind="request", revision=1, id=item["id"], subject=subject,
                service=item["service"], goal=item["goal"], phase=item["phase"],
                integration=dict(source="inferred", capability="access", evidence=item["evidence"],
                                 files=[], method=dict(profile=PROFILE, authentication=item["authentication"],
                                                      parameters=params,
                                                      requires=item["permissions"])))


def targets(entries):
    """Optional operator restrictions. No provider registry is required."""
    result = []
    for entry in entries:
        require(all(v.isprintable() and v.strip() == v and v for v in entry),
                "Supply a service, account and principal.")
        result.append(dict(zip(TARGET, entry)))
    return result


class ReviewError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def _expiry(text):
    if text.isascii() and text.isdecimal():
        return int(text)
    date = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    require(date.tzinfo is not None, "A provider deadline needs a timezone.")
    return int(date.timestamp())


def _inspection(config, target, step, auth):
    """Prepare a bounded read. No credential, DNS or request during review."""
    if not step:
        return None
    route = getattr(config, "inspection", None)
    if route and route.recipient() == target:
        return route.prepare(step, auth)
    if step["operation"] not in ("GET", "SFTP_READ"):
        require(not getattr(config, "token_origin", None),
                "A configured token inspection requires the advertised GET.")
        return None  # The operator performs an explicitly manual inspection.
    origin = getattr(config, "token_origin", None)
    require(origin and step["operation"] == "GET",
            "No matching host inspection. Check the advertised target and operation.")
    header = config.header
    args = step.get("parameters", {})
    require(set(args) == {"origin", "path", "select"} and args["origin"] == origin
            and auth == authentication.token_method(header),
            "The inspection must match the operator's HTTPS origin and authentication exactly.")
    query = dict(path=args["path"], select=args["select"], auth=auth["method"])
    provider.validate(origin, query, methods=provider.HTTPS_METHODS)

    def fetch(check):
        return provider.prepare(origin, query, origin, header, before_request=check)()
    return fetch


def _readback(guide, rights, deadline, auth_label):
    """Return the observed rights, or None after passed probes, and the expiry the service enforces."""
    t = guide.text
    guide.steps("verify")
    if guide.placed["verification"] == "host":
        # The approved plan says that the service shows no effective access.
        print(t("Il servizio non mostra i diritti effettivi. Esegui ogni prova elencata. Invio per fermarti al primo esito diverso o dubbio.",
                "The service shows no effective rights. Run every listed probe. Return to stop at the first different or doubtful result."))
        guide.rights(rights)
        require(input(t("Scrivi TESTED solo se ogni prova ha dato il risultato atteso > ",
                        "Type TESTED only if every probe gave the expected result > ")) == "TESTED",
                "A verification probe did not pass.")
        observed = None
    else:
        print(t("Controlla nella console i diritti effettivi, inclusi quelli ereditati. Invio per fermarti se ci sono differenze o dubbi.",
                "Check effective rights in a fresh provider view, including inheritance. Return to stop on differences or uncertainty."))
        guide.rights(rights)
        rows = input(t("Numeri dei permessi con ambito esatto, separati da spazi > ",
                       "Only the rows present with exact scope, by number separated by spaces > ")).split()
        require(rows and all(x.isascii() and x.isdecimal() for x in rows),
                "No independent permission observation.")
        indices = sorted(int(x) for x in rows)
        require(len(indices) == len(set(indices)) and 1 <= indices[0] <= indices[-1] <= len(rights),
                "Unknown or duplicate permission row.")
        observed = [rights[i - 1] for i in indices]
    observed_auth = input(t(
        "Metodo di autenticazione verificato (per http.api_key aggiungi spazio e nome header). Nessun segreto > ",
        "Observed authentication method (for http.api_key add a space and header name). No secrets > "))
    require(observed_auth == auth_label, "Authentication missing or different from the approved method.")
    if guide.placed["expiry"] == "host":
        # Nothing at the service ends this access in time. The approved deadline does.
        text = input(t("Scadenza applicata dal servizio, se esiste (Invio se non scade mai) > ",
                       "Expiry enforced by the service, if any (Return if it never ends) > ")).strip()
        expiry = _expiry(text) if text else None
        require(expiry is None or time.time() < expiry, "Provider access already ended.")
    else:
        expiry = _expiry(input(t("Scadenza effettiva del provider (secondi Unix o ISO 8601 con fuso) > ",
                                 "Actual provider-enforced expiry (Unix seconds or ISO 8601 with zone) > ")).strip())
        require(time.time() < expiry <= deadline, "Missing, expired or excessive provider lifetime.")
    return observed, expiry


def _record(path, data):
    # Persist recovery information before a change. Retain the previous copy
    # until its replacement (including the assigned native ID) is complete.
    with NamedTemporaryFile("w", dir=path.parent, delete=False) as out:
        try:
            json.dump(data, out, indent=2)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        except BaseException:
            os.unlink(out.name)
            raise


def reminders():
    for path in channel.private_directory(create=True).glob("revoke-*.json"):
        show(f"Unconfirmed provider cleanup. Review the saved plan at {path}")


def review(config, allowed, evidence, request, trust):
    """Called only after the Rust parser has checked the complete plan shape."""
    proposal = request["integration"]
    require(proposal["source"] == "inferred" and proposal["capability"] == "access"
            and not proposal["files"] and not request.get("extensions"),
            "This host reviews inferred plans without artifacts or extensions.")
    require(set(proposal["evidence"]) <= evidence.keys(), "Cite only available evidence.")
    method = proposal["method"]
    params, rights = method["parameters"], method["requires"]
    plan = params["plan"]
    target = dict(service=request["service"], account=params["account"], principal=params["principal"])
    if allowed and target not in allowed:
        raise ReviewError("target_mismatch", "The proposed recipient or account is outside the operator's targets.")
    auth_label = provider.authentication_label(method.get("authentication"))
    fetch = _inspection(config, target, plan.get("inspect"), method["authentication"])
    key = request["id"]
    placed = manual.enforcement(params)
    guide = manual.Guide(config, plan, placed)
    t = guide.text
    binding = trust.present(request, guide)
    guide.preview(request, evidence, target, rights, bool(fetch), auth_label)
    if not binding.existing:
        print(t("APPROVE+SAVE approva e ricorda il mandato di revisione per questo ambito per 7 giorni.",
                "APPROVE+SAVE approves and saves the review mandate for this scope for 7 days."))
        print(t("Ogni nuova richiesta richiede ammissione e approvazione separate.",
                "Every new request still requires admission and approval."))
    choice = input("APPROVE / CLARIFY / UNBOUND > ").strip()
    binding.check(require_admission=False)
    if choice == "CLARIFY":
        question = input(t("Domanda da inviare all’agente, senza segreti > ",
                           "Question for the requesting agent, no secrets > ")).strip()
        require(question.isprintable() and len(question) <= 1000, "Invalid clarification.")
        raise ReviewError("manual_clarification", question or "Clarify the manual steps before review.")
    if choice == "UNBOUND":
        raise ReviewError("delegation_required", "An authorized owner must establish the provider mandate.")
    approved = choice in ("APPROVE", "APPROVE+SAVE")
    if approved:
        binding.activate(choice == "APPROVE+SAVE")

    def install(deadline):
        # The authenticated terminal operator is also the trusted Provisioner
        # and observer for this deployment. The agent has no input on this channel.
        reminder = channel.private_directory(create=True) / f"revoke-{key}.json"
        recovery = dict(id=key, subject=request["subject"], target=target, authentication=method["authentication"],
                        latest_expiry=deadline, revoke=plan["revoke"])
        _record(reminder, recovery)
        change = None
        actual_expiry = None  # What the service enforces. None if its credential never ends.
        ends = deadline       # When use stops. Never later than the approval.
        tested = placed["verification"] == "host"
        inspecting = False

        def cleanup():
            print("\n──── Provider cleanup ────", key, json.dumps(target))
            print(t("Annulla solo le modifiche di questa richiesta, anche se parziali.",
                    "Remove only this request's changes. Check for partial installation."))
            if change:
                print(t("Riferimento", "Provider record"), json.dumps(change))
            guide.steps("revoke")
            show(t("Promemoria di ripristino", "Recovery record pending removal") + f"   {reminder}")
            native = placed["expiry"] == "service" and actual_expiry is not None
            if not inspecting and native and time.time() >= actual_expiry:
                print(t("Permesso scaduto. Verifica la rimozione prima di eliminare il promemoria.",
                        "Native deadline reached. Verify cleanup independently and retire the record."))
                return
            confirm = t("Scrivi REMOVED solo dopo aver verificato la rimozione dei nuovi permessi > ",
                        "Type REMOVED after checking that no new rights remain > ")
            if placed["removal"] == "host":
                print(t("Smetti subito di usare la credenziale. Il servizio non conferma da solo la rimozione: "
                        "chiedila a chi lo gestisce e segui i passaggi qui sopra.",
                        "Stop using the credential now. The service will not confirm removal by itself. "
                        "Ask its operator and follow the steps above."))
                confirm = t("Scrivi REMOVED solo a rimozione osservata e copia distrutta. Invio conserva il promemoria > ",
                            "Type REMOVED only once removal is observed and your copy is destroyed. "
                            "Return keeps the reminder > ")
            elif placed["expiry"] == "host":
                print(t("Il servizio non fa scadere da solo questo accesso. Rimuovilo ora.",
                        "The service will not end this access by itself. Remove it now."))
            require(input(confirm) == "REMOVED", "Removal unconfirmed. Follow the saved cleanup plan.")
            reminder.unlink()

        try:
            binding.check()
            print(t("\n──── Provisioner · ora applica i passaggi nel provider ────",
                    "\n──── Provisioner · apply in the provider's own tools ────"))
            print("Target       ", json.dumps(target))
            print("deadline_utc ", _utc(deadline), f"({deadline})", t("scadenza massima", "latest expiry"))
            guide.steps("apply")
            change = input(t("ID della modifica o del record di audit, senza segreti (Invio se fallita) > ",
                             "New grant or provider audit reference, no secrets (Return on failure) > ")).strip()
            require(change and change.isprintable() and len(change) <= 256, "No provider record.")
            _record(reminder, dict(recovery, change=change))
            binding.check()
            observed, actual_expiry = _readback(guide, rights, deadline, auth_label)
            if actual_expiry is not None:
                ends = min(actual_expiry, deadline)
        except BaseException:
            cleanup()
            raise

        def check():
            binding.check()
            require(time.time() < ends, "Provider access expired.")

        def refresh():
            nonlocal observed, inspecting
            inspecting = True
            check()
            print(t("Ricontrolla l’identità temporanea", "Recheck this temporary identity"), json.dumps(target))
            observed, expiry = _readback(guide, rights, ends, auth_label)
            require(expiry == actual_expiry, "The provider binding changed.")

        def inspect():
            require(request["phase"] == "build", "This trial stops before application use.")
            check()
            guide.steps("inspect")
            if fetch:
                result = fetch(check)
            else:
                print(t("Esegui solo questa lettura con l’identità temporanea. Escludi tutte le credenziali.",
                        "Perform this one read under the temporary identity. Exclude all credentials."))
                raw = input(t("Metadati della lettura in un solo valore JSON, Invio per interrompere > ",
                              "Provider metadata from this read as one JSON value, Return to withhold > "))
                require(raw and len(raw.encode()) <= 65536, "No bounded metadata result.")
                result = parse('{"value":' + raw + '}')
                require(set(result) == {"value"}, "Expected a single JSON value.")
                result = result["value"]
            check()
            return result

        # After passed probes the binding stands for the approved rights. Nothing was read back.
        return Installation(lambda: rights if tested else observed, inspect, cleanup, before_use=refresh,
                            expires_at=actual_expiry, tested=tested)

    return ProviderPlan(install, config.authority["provisioner"], params["ttl_seconds"], approved, binding)
