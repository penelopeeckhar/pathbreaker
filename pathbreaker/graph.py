"""Construction du graphe d'attaque.

Nœuds : points d'entrée, machines, fonctions, identités, données sensibles.
Arêtes : une action concrète qu'un attaquant peut faire pour avancer d'un cran.
Chaque arête connaît les corrections qui la suppriment : il suffit d'une seule.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from itertools import product

from .config import Config
from .fixes import GITHUB, Fix
from .iam import Decision, as_list, authorize, evaluate, is_admin
from .model import DataStore, Inventory, Principal, Workload, account_of

INTERNET = "entree:internet"
ANY_REPO = "entree:depot-github-quelconque"
LEAKED_KEY = "entree:cle-divulguee"
ADMIN = "cible:admin-du-compte"
ENTRIES = (INTERNET, ANY_REPO, LEAKED_KEY)
WORLD = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = (22, 3389)

# technique -> (libellé, identifiant MITRE ATT&CK)
TECHNIQUES = {
    "exploit_web": ("Exploiter le service web publié (SSRF)", "T1190"),
    "admin_port": ("Attaquer un port d'administration ouvert au monde", "T1133"),
    "imds_theft": ("Voler les identifiants du rôle via les métadonnées", "T1552.005"),
    "shell_role": ("Utiliser le rôle depuis la machine compromise", "T1078.004"),
    "public_function": ("Exploiter la fonction exposée sans authentification", "T1190"),
    "function_role": ("Lire les identifiants du rôle dans la fonction", "T1552.001"),
    "oidc_any_repo": ("Prendre le rôle depuis un dépôt GitHub étranger", "T1199"),
    "public_trust": ("Prendre le rôle depuis n'importe quel compte AWS", "T1199"),
    "leaked_key": ("Utiliser une clé d'accès longue durée divulguée", "T1078.004"),
    "assume_role": ("Rebondir par sts:AssumeRole", "T1548.005"),
    "policy_version": ("Réécrire sa propre politique (CreatePolicyVersion)", "T1098.003"),
    "self_attach": ("S'attribuer une politique administrateur", "T1098.003"),
    "update_trust": ("Modifier la politique de confiance d'un rôle", "T1098.003"),
    "create_key": ("Créer une clé d'accès pour un autre utilisateur", "T1098.001"),
    "passrole_lambda": ("Donner un rôle à une nouvelle fonction (PassRole)", "T1548.005"),
    "passrole_ec2": ("Donner un rôle à une nouvelle machine (PassRole)", "T1548.005"),
    "passrole_ecs": ("Donner un rôle à une nouvelle tâche ECS (PassRole)", "T1548.005"),
    "passrole_cloudformation": ("Donner un rôle à une nouvelle pile CloudFormation", "T1548.005"),
    "lambda_code": ("Remplacer le code d'une fonction existante", "T1648"),
    "ssm_command": ("Exécuter une commande par SSM", "T1651"),
    "admin": ("Droits administrateur déjà présents", "T1078.004"),
    "public_bucket": ("Lire un bucket public", "T1530"),
    "read_s3": ("Lire les objets du bucket", "T1530"),
    "read_secret": ("Lire le secret", "T1555.006"),
    "read_dynamodb": ("Lire la table DynamoDB", "T1530"),
    "public_db": ("Attaquer une base de données exposée sur Internet", "T1190"),
    "rds_snapshot": ("Copier la base par un instantané partagé", "T1537"),
}


LABELS = {
    INTERNET: "Internet",
    ANY_REPO: "dépôt GitHub quelconque",
    LEAKED_KEY: "clé divulguée",
    ADMIN: "administrateur du compte",
}


def label(node: str) -> str:
    """Nom lisible d'un nœud. Les clés internes, elles, restent stables pour le gate."""
    if node in LABELS:
        return LABELS[node]
    kind, name = node.split(":", 1)
    base, _, mode = name.partition("#")
    plain, _, scope = base.partition("@")
    if scope:
        base = f"{LABELS.get(f'{kind}:{plain}', plain)} [{scope}]"
    if kind == "ec2":
        return f"{base} ({'accès système' if mode == 'shell' else 'service web'})"
    return f"{base} (fonction)" if kind == "lambda" else base


@dataclass
class Edge:
    src: str
    dst: str
    technique: str
    fixes: list[Fix] = field(default_factory=list)
    conditional: bool = False
    note: str = ""

    @property
    def label(self) -> str:
        return TECHNIQUES[self.technique][0]

    @property
    def mitre(self) -> str:
        return TECHNIQUES[self.technique][1]

    @property
    def key(self) -> str:
        return f"{self.src} -[{self.technique}]-> {self.dst}"


@dataclass
class Path:
    edges: list[Edge]

    @property
    def entry(self) -> str:
        return self.edges[0].src

    @property
    def target(self) -> str:
        return self.edges[-1].dst

    @property
    def key(self) -> str:
        return " | ".join(e.key for e in self.edges)

    @property
    def nodes(self) -> list[str]:
        return [self.edges[0].src] + [e.dst for e in self.edges]

    @property
    def fixes(self) -> dict[str, Fix]:
        return {f.key: f for e in self.edges for f in e.fixes}

    @property
    def conditional(self) -> bool:
        return any(e.conditional for e in self.edges)

    def __str__(self) -> str:
        return " → ".join(label(n) for n in self.nodes)


def admin_node(p: Principal) -> str:
    return f"{ADMIN}@{p.scope}" if p.scope else ADMIN


def nacl_allows(w: Workload, port: int) -> bool:
    """Première règle entrante applicable, dans l'ordre des numéros, pour une adresse quelconque."""
    for rule in sorted(w.nacl, key=lambda r: r["number"]):
        if rule["cidr"] not in WORLD or rule["proto"] not in ("-1", "6"):
            continue
        if rule["proto"] == "-1" or rule["from"] <= port <= rule["to"]:
            return bool(rule["allow"])
    return not w.nacl  # aucune NACL connue : on garde le chemin


class Builder:
    def __init__(self, inv: Inventory, cfg: Config) -> None:
        self.inv, self.cfg = inv, cfg
        self.edges: list[Edge] = []
        self.admins = {p.arn for p in inv.principals.values() if is_admin(inv, p)}

    def build(self) -> list[Edge]:
        for w in self.inv.workloads.values():
            self._ec2(w) if w.kind == "ec2" else self._function(w)
        for p in self.inv.principals.values():
            self._entry_trust(p)
            self._entry_key(p)
            if p.arn in self.admins:
                self._add(
                    p.node,
                    admin_node(p),
                    "admin",
                    [Fix("remove_admin", p.node, f"Retirer les droits administrateur de {p.name}")],
                )
                continue
            self._lateral(p)
            for store in self.inv.data.values():
                if store.sensitive:
                    self._read(p, store)
        for store in self.inv.data.values():
            self._public_bucket(store)
            self._public_db(store)
        return self.edges

    # --- Outils ------------------------------------------------------------------
    def _add(
        self,
        src: str,
        dst: str,
        technique: str,
        fixes: list[Fix],
        decision: Decision = Decision.ALLOW,
        note: str = "",
    ) -> None:
        if src == dst:
            return
        if self.cfg.is_required(src, dst):
            fixes, note = [], "accès métier requis"
        self.edges.append(Edge(src, dst, technique, fixes, decision is Decision.CONDITIONAL, note))

    def _can(self, p: Principal, action: str, resource: str, **kw: object) -> Decision:
        return authorize(self.inv, p, action, resource, **kw)  # type: ignore[arg-type]

    def _deny(self, p: Principal, actions: list[str], resource: str) -> Fix:
        short = resource.split(":")[-1].split("/", 1)[-1] if resource != "*" else "*"
        if resource in self.inv.keys:
            short = f"la clé {self.inv.keys[resource].name}"
        title = f"Retirer {', '.join(actions)} sur {short} à {p.node}"
        return Fix("deny_action", p.node, title, {"actions": actions, "resources": [resource]})

    # --- Points d'entrée -----------------------------------------------------------
    def _ec2(self, w: Workload) -> None:
        web, shell = f"{w.node}#web", f"{w.node}#shell"
        if w.public_ip and w.internet_route:
            for gid in w.security_groups:
                group = self.inv.security_groups[gid]
                for rule in group.ingress:
                    if rule["cidr"] not in WORLD:
                        continue
                    everything = rule["proto"] == "-1"
                    port = f"le port {rule['from']}"
                    fix = Fix(
                        "close_port", w.node,
                        f"Fermer {'tous les ports' if everything else port} "
                        f"de {group.name} à {rule['cidr']}",
                        {"group": group.name, **rule},
                    )  # fmt: skip
                    risky = [
                        p for p in ADMIN_PORTS if everything or rule["from"] <= p <= rule["to"]
                    ]
                    if risky:
                        if any(nacl_allows(w, p) for p in risky):
                            self._add(INTERNET, shell, "admin_port", [fix])
                    elif nacl_allows(w, rule["from"]):
                        public = self.cfg.is_public_service(w.node, rule["from"])
                        note = "service public assumé" if public else ""
                        self._add(INTERNET, web, "exploit_web", [] if public else [fix], note=note)
        if w.role_arn in self.inv.principals:
            role = self.inv.principals[w.role_arn].node
            if w.imds_v1:
                fix = Fix("require_imdsv2", w.node, f"Imposer IMDSv2 sur {w.name}")
                self._add(web, role, "imds_theft", [fix])
            self._add(shell, role, "shell_role", [], note="inhérent au rôle d'instance")
        if self.cfg.assume_rce:
            self._add(web, shell, "exploit_web", [], note="hypothèse : exécution de code")

    def _function(self, w: Workload) -> None:
        if w.url_auth == "NONE":
            fix = Fix("protect_function_url", w.node, f"Authentifier l'URL de {w.name} (AWS_IAM)")
            self._add(INTERNET, w.node, "public_function", [fix])
        if w.role_arn in self.inv.principals:
            role = self.inv.principals[w.role_arn].node
            self._add(w.node, role, "function_role", [], note="inhérent au rôle d'exécution")

    def _entry_trust(self, p: Principal) -> None:
        for stmt in p.trust:
            if stmt["Effect"] != "Allow":
                continue
            block = stmt.get("Principal")
            federated = as_list(block.get("Federated")) if isinstance(block, dict) else []
            if any(GITHUB in f for f in federated):
                # On joue l'attaquant : son dépôt obtient-il le rôle ?
                ctx = {
                    f"{GITHUB}:sub": "repo:attaquant/depot-pirate:ref:refs/heads/main",
                    f"{GITHUB}:aud": "sts.amazonaws.com",
                }
                got = evaluate(p.trust, "sts:AssumeRoleWithWebIdentity", "*", ctx)
                if got.granted:
                    subjects = self.cfg.trusted_subjects or ["repo:<organisation>/<depot>:<ref>"]
                    fix = Fix(
                        "restrict_oidc", p.node,
                        f"Limiter {p.name} aux dépôts GitHub approuvés", {"subjects": subjects},
                    )  # fmt: skip
                    self._add(ANY_REPO, p.node, "oidc_any_repo", [fix], got)
            wide = block == "*" or (isinstance(block, dict) and "*" in as_list(block.get("AWS")))
            if wide:
                ctx = {"aws:PrincipalAccount": "999999999999"}
                got = evaluate([stmt], "sts:AssumeRole", "*", ctx)
                if got.granted:
                    fix = Fix(
                        "restrict_trust", p.node, f"Limiter la confiance de {p.name} au compte"
                    )
                    self._add(INTERNET, p.node, "public_trust", [fix], got)

    def _entry_key(self, p: Principal) -> None:
        if any(k["active"] for k in p.access_keys):
            fix = Fix("disable_key", p.node, f"Désactiver la clé d'accès longue durée de {p.name}")
            self._add(LEAKED_KEY, p.node, "leaked_key", [fix])

    def _public_bucket(self, store: DataStore) -> None:
        if store.kind != "s3" or store.public_blocked:
            return
        anyone = [s for s in store.policy if s.get("Principal") in ("*", {"AWS": "*"})]
        got = evaluate(anyone, "s3:GetObject", f"{store.arn}/objet")
        if got.granted:
            fix = Fix("block_public_bucket", store.node, f"Bloquer l'accès public à {store.name}")
            self._add(INTERNET, store.node, "public_bucket", [fix], got)

    # --- Mouvements latéraux et élévations de privilèges ------------------------------
    def _lateral(self, p: Principal) -> None:
        inv = self.inv
        for arn in p.managed_policies:
            got = self._can(p, "iam:CreatePolicyVersion", arn)
            if got.granted:
                self._add(p.node, admin_node(p), "policy_version", [self._deny(p, ["iam:CreatePolicyVersion"], arn)], got)  # fmt: skip
        for verb in ("Attach", "Put"):
            action = f"iam:{verb}{p.kind.capitalize()}Policy"
            got = self._can(p, action, p.arn)
            if got.granted:
                self._add(
                    p.node, admin_node(p), "self_attach", [self._deny(p, [action], p.arn)], got
                )

        for q in inv.principals.values():
            if q.arn == p.arn:
                continue
            if q.account != p.account:
                # Entre comptes, seul sts:AssumeRole permet de changer d'identité.
                if q.kind == "role":
                    self._assume(p, q)
                continue
            if q.kind == "user":
                got = self._can(p, "iam:CreateAccessKey", q.arn)
                if got.granted:
                    self._add(p.node, q.node, "create_key", [self._deny(p, ["iam:CreateAccessKey"], q.arn)], got)  # fmt: skip
                continue
            self._assume(p, q)
            got = self._can(p, "iam:UpdateAssumeRolePolicy", q.arn)
            if got.granted:
                self._add(p.node, q.node, "update_trust", [self._deny(p, ["iam:UpdateAssumeRolePolicy"], q.arn)], got)  # fmt: skip
            self._passrole(p, q)

        for w in inv.workloads.values():
            if account_of(w.arn) != p.account:
                continue
            if w.kind == "lambda":
                got = self._can(p, "lambda:UpdateFunctionCode", w.arn)
                if got.granted:
                    self._add(p.node, w.node, "lambda_code", [self._deny(p, ["lambda:UpdateFunctionCode"], w.arn)], got)  # fmt: skip
            else:
                for action in ("ssm:SendCommand", "ssm:StartSession"):
                    got = self._can(p, action, w.arn)
                    if got.granted:
                        self._add(p.node, f"{w.node}#shell", "ssm_command", [self._deny(p, [action], w.arn)], got)  # fmt: skip

    def _assume(self, p: Principal, q: Principal) -> None:
        got = self._can(
            p, "sts:AssumeRole", q.arn,
            resource_policy=q.trust, needs_resource_policy=True, resource_account=q.account,
        )  # fmt: skip
        if got.granted:
            fix = self._deny(p, ["sts:AssumeRole"], q.arn)
            self._add(p.node, q.node, "assume_role", [fix], got)

    def _passrole(self, p: Principal, q: Principal) -> None:
        """PassRole seul ne donne rien : il faut aussi pouvoir lancer un service qui prend le rôle."""
        trusted = {
            s
            for stmt in q.trust
            if stmt["Effect"] == "Allow" and isinstance(stmt.get("Principal"), dict)
            for s in as_list(stmt["Principal"].get("Service"))
        }
        prefix = f"{self.inv.region}:{p.account}"
        function = f"arn:aws:lambda:{prefix}:function:nouvelle"
        launchers = {
            "lambda.amazonaws.com": (
                "passrole_lambda",
                [("lambda:CreateFunction", function), ("lambda:InvokeFunction", function)],
            ),
            "ec2.amazonaws.com": (
                "passrole_ec2",
                [("ec2:RunInstances", f"arn:aws:ec2:{prefix}:instance/*")],
            ),
            "ecs-tasks.amazonaws.com": (
                "passrole_ecs",
                [
                    ("ecs:RegisterTaskDefinition", "*"),
                    ("ecs:RunTask", f"arn:aws:ecs:{prefix}:task-definition/nouvelle:1"),
                ],
            ),
            "cloudformation.amazonaws.com": (
                "passrole_cloudformation",
                [
                    (
                        "cloudformation:CreateStack",
                        f"arn:aws:cloudformation:{prefix}:stack/nouvelle/*",
                    )
                ],
            ),
        }
        for service, (technique, needed) in launchers.items():
            if service not in trusted:
                continue
            passed = self._can(p, "iam:PassRole", q.arn, ctx={"iam:PassedToService": service})
            decisions = [passed] + [self._can(p, a, r) for a, r in needed]
            if all(d.granted for d in decisions):
                worst = (
                    Decision.CONDITIONAL if Decision.CONDITIONAL in decisions else Decision.ALLOW
                )
                fixes = [
                    self._deny(p, ["iam:PassRole"], q.arn),
                    self._deny(p, [needed[0][0]], "*"),
                ]
                self._add(p.node, q.node, technique, fixes, worst)

    # --- Lecture des données -----------------------------------------------------------
    def _read(self, p: Principal, store: DataStore) -> None:
        if store.kind == "rds":
            self._snapshot(p, store)
            return
        if store.kind == "s3":
            actions, technique = ["s3:GetObject"], "read_s3"
            candidates = {f"{store.arn}/objet"} | {
                r.replace("*", "objet")
                for s in p.statements
                for r in as_list(s.get("Resource"))
                if r.startswith(f"{store.arn}/")
            }
            denied = f"{store.arn}/*"
        elif store.kind == "dynamodb":
            verbs = ("GetItem", "BatchGetItem", "Query", "Scan")
            actions, technique = [f"dynamodb:{v}" for v in verbs], "read_dynamodb"
            candidates, denied = {store.arn}, store.arn
        else:
            actions, technique = ["secretsmanager:GetSecretValue"], "read_secret"
            candidates, denied = {store.arn}, store.arn
        got = Decision.NONE
        for action, resource in product(actions, sorted(candidates)):
            result = self._can(
                p, action, resource, resource_policy=store.policy, resource_account=store.account
            )
            if result.granted and got is not Decision.ALLOW:
                got = result
        if not got.granted:
            return
        fixes = [self._deny(p, actions, denied)]
        if key := self.inv.keys.get(store.kms_key or ""):
            # Donnée chiffrée par une clé client : sans kms:Decrypt, la lecture échoue.
            kms = self._can(
                p, "kms:Decrypt", key.arn,
                resource_policy=key.policy, needs_resource_policy=True,
                resource_account=account_of(key.arn),
            )  # fmt: skip
            if not kms.granted:
                return
            if kms is Decision.CONDITIONAL:
                got = kms
            fixes.append(self._deny(p, ["kms:Decrypt"], key.arn))
        self._add(p.node, store.node, technique, fixes, got)

    def _snapshot(self, p: Principal, store: DataStore) -> None:
        """Créer un instantané puis l'ouvrir à un autre compte : la base part sans mot de passe.

        Une base chiffrée est écartée : la partager exige en plus des droits sur sa clé.
        """
        if store.encrypted or store.account != p.account:
            return
        copy = store.arn.replace(":db:", ":snapshot:") + "-copie"
        steps = [("rds:CreateDBSnapshot", store.arn), ("rds:ModifyDBSnapshotAttribute", copy)]
        decisions = [self._can(p, action, resource) for action, resource in steps]
        if all(d.granted for d in decisions):
            worst = Decision.CONDITIONAL if Decision.CONDITIONAL in decisions else Decision.ALLOW
            fixes = [self._deny(p, [action], "*") for action, _ in steps]
            self._add(p.node, store.node, "rds_snapshot", fixes, worst)

    def _public_db(self, store: DataStore) -> None:
        if store.kind != "rds" or not store.public_endpoint or store.port is None:
            return
        for gid in store.security_groups:
            group = self.inv.security_groups[gid]
            for rule in group.ingress:
                covers = rule["proto"] == "-1" or rule["from"] <= store.port <= rule["to"]
                if rule["cidr"] in WORLD and covers:
                    title = f"Fermer le port {store.port} de {group.name} à {rule['cidr']}"
                    fix = Fix("close_port", store.node, title, {"group": group.name, **rule})
                    self._add(INTERNET, store.node, "public_db", [fix])


def build(inv: Inventory, cfg: Config) -> list[Edge]:
    return Builder(inv, cfg).build()


def targets(inv: Inventory) -> set[str]:
    admins = {f"{ADMIN}@{scope}" for scope in inv.accounts} or {ADMIN}
    return admins | {d.node for d in inv.data.values() if d.sensitive}


def find_paths(
    edges: list[Edge], goals: set[str], max_len: int = 8, limit: int = 1000
) -> list[Path]:
    """Tous les chemins simples entrée → cible, du plus court au plus long."""
    out = defaultdict(list)
    for e in edges:
        out[e.src].append(e)
    found: list[Path] = []
    frontier: list[list[Edge]] = [[e] for entry in ENTRIES for e in out[entry]]
    while frontier and len(found) < limit:
        nxt: list[list[Edge]] = []
        for trail in frontier:
            last = trail[-1].dst
            if last in goals:
                found.append(Path(trail))
                continue
            if len(trail) < max_len:
                seen = {trail[0].src} | {e.dst for e in trail}
                nxt += [[*trail, e] for e in out[last] if e.dst not in seen]
        frontier = nxt
    return found


def analyse(inv: Inventory, cfg: Config) -> list[Path]:
    return find_paths(build(inv, cfg), targets(inv))
