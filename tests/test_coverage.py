"""Services, réseau et comptes multiples."""

import pytest

from pathbreaker.collect import Collector
from pathbreaker.config import Config
from pathbreaker.controls import check
from pathbreaker.fixes import simulate
from pathbreaker.graph import INTERNET, analyse, build, nacl_allows
from pathbreaker.iam import Decision, authorize
from pathbreaker.lab.org import seed_org
from pathbreaker.lab.seed import _policy, _trust
from pathbreaker.model import Inventory, Principal, Workload, merge
from pathbreaker.planner import plan

RESTRICTED = [{"Key": "classification", "Value": "restricted"}]


@pytest.fixture
def lab(twin):
    """Compte vide, avec de quoi créer des ressources puis relire l'inventaire."""
    twin._post("reset")

    def client(name):
        return twin.session().client(name, endpoint_url=twin.endpoint)

    client.collect = lambda: Collector(twin.session(), twin.endpoint).collect()
    return client


def edges(inv):
    return {e.key for e in build(inv, Config())}


def role(client, name, trust, *stmts):
    iam = client("iam")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(trust))
    iam.put_role_policy(RoleName=name, PolicyName=name, PolicyDocument=_policy(*stmts))


# --- Nouveaux services -------------------------------------------------------------
@pytest.mark.parametrize(
    ("service", "actions", "technique"),
    [
        ("ecs-tasks", ["ecs:RegisterTaskDefinition", "ecs:RunTask"], "passrole_ecs"),
        ("cloudformation", ["cloudformation:CreateStack"], "passrole_cloudformation"),
        ("ec2", ["ec2:RunInstances"], "passrole_ec2"),
    ],
)
def test_passrole_par_service(lab, service, actions, technique):
    role(lab, "puissant", {"Service": f"{service}.amazonaws.com"}, ("s3:*", "*"))
    role(lab, "complet", {"Service": "ec2.amazonaws.com"}, ([*actions, "iam:PassRole"], "*"))
    role(lab, "partiel", {"Service": "ec2.amazonaws.com"}, (["iam:PassRole"], "*"))
    found = edges(lab.collect())
    assert f"role:complet -[{technique}]-> role:puissant" in found
    assert not [e for e in found if e.startswith("role:partiel -[passrole")]


def test_table_dynamodb_sensible(lab):
    table = lab("dynamodb").create_table(
        TableName="dossiers",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=RESTRICTED,
    )["TableDescription"]["TableArn"]
    ec2 = {"Service": "ec2.amazonaws.com"}
    role(lab, "lecteur", ec2, ("dynamodb:Query", table))
    role(lab, "redacteur", ec2, ("dynamodb:PutItem", table))
    inv = lab.collect()
    found = edges(inv)
    assert "role:lecteur -[read_dynamodb]-> dynamodb:dossiers" in found
    assert not [e for e in found if e.startswith("role:redacteur")]


def database(lab, **options):
    group = lab("ec2").describe_security_groups()["SecurityGroups"][0]["GroupId"]
    lab("ec2").authorize_security_group_ingress(
        GroupId=group, IpProtocol="tcp", FromPort=5432, ToPort=5432, CidrIp="0.0.0.0/0"
    )
    lab("rds").create_db_instance(
        DBInstanceIdentifier="patients",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        Port=5432,
        MasterUsername="admin",
        MasterUserPassword="valeur-fictive",
        VpcSecurityGroupIds=[group],
        Tags=RESTRICTED,
        **options,
    )


def test_base_rds_exposee_puis_fermee(lab):
    database(lab, PubliclyAccessible=True, StorageEncrypted=True)
    inv = lab.collect()
    paths = analyse(inv, Config())
    assert [p.target for p in paths] == ["rds:patients"]
    assert analyse(simulate(inv, plan(inv, Config()).fixes), Config()) == []
    assert "RDS.2" in {f.ref for f in check(inv)}


def test_base_rds_privee(lab):
    database(lab, PubliclyAccessible=False, StorageEncrypted=True)
    assert analyse(lab.collect(), Config()) == []


@pytest.mark.parametrize("encrypted", [False, True])
def test_vol_de_base_par_instantane(lab, encrypted):
    database(lab, PubliclyAccessible=False, StorageEncrypted=encrypted)
    actions = ["rds:CreateDBSnapshot", "rds:ModifyDBSnapshotAttribute"]
    role(lab, "sauvegarde", {"Service": "ec2.amazonaws.com"}, (actions, "*"))
    found = edges(lab.collect())
    assert ("role:sauvegarde -[rds_snapshot]-> rds:patients" in found) is not encrypted


def test_acl_publique_signalee(lab):
    s3 = lab("s3")
    for name, ownership in (("ouvert", "ObjectWriter"), ("ferme", "BucketOwnerEnforced")):
        where = {"LocationConstraint": "eu-west-3"}
        s3.create_bucket(Bucket=name, CreateBucketConfiguration=where, ObjectOwnership=ownership)
    s3.put_bucket_acl(Bucket="ouvert", ACL="public-read")
    assert [f.node for f in check(lab.collect()) if f.ref == "PB.5"] == ["s3:ouvert"]


# --- Réseau ------------------------------------------------------------------------
def test_sans_route_internet_pas_d_entree(vulnerable, cfg):
    inv = vulnerable.clone()
    assert any(w.internet_route for w in inv.workloads.values() if w.kind == "ec2")
    for w in inv.workloads.values():
        w.internet_route = False
    assert not any(p.entry == INTERNET and "ec2:" in p.key for p in analyse(inv, cfg))


def rule(number, allow, low=0, high=65535, proto="-1", cidr="0.0.0.0/0"):
    return {
        "number": number, "allow": allow, "proto": proto, "from": low, "to": high, "cidr": cidr,
    }  # fmt: skip


def test_nacl_premiere_regle_gagnante():
    w = Workload("i", "i", "ec2", "arn:aws:ec2:r:1:instance/i")
    assert nacl_allows(w, 22)
    w.nacl = [rule(100, True), rule(90, False, 22, 22, "6"), rule(32767, False)]
    assert not nacl_allows(w, 22)
    assert nacl_allows(w, 443)
    w.nacl = [rule(100, True, cidr="10.0.0.0/8"), rule(32767, False)]
    assert not nacl_allows(w, 443)


def test_nacl_lue_depuis_aws(vulnerable, cfg):
    inv = vulnerable.clone()
    web = next(w for w in inv.workloads.values() if w.node == "ec2:web-front")
    assert web.nacl
    web.nacl = [rule(1, False, 22, 22, "6"), *web.nacl]
    techniques = {e.technique for p in analyse(inv, cfg) for e in p.edges}
    assert "admin_port" not in techniques
    assert "exploit_web" in techniques


# --- NotPrincipal et comptes multiples ------------------------------------------------
def test_notprincipal_refuse_tous_les_autres():
    allowed = Principal("arn:aws:iam::1:role/a", "a", "role")
    other = Principal("arn:aws:iam::1:role/b", "b", "role")
    for p in (allowed, other):
        p.statements = [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]
    policy = [
        {
            "Effect": "Deny",
            "NotPrincipal": {"AWS": allowed.arn},
            "Action": "s3:*",
            "Resource": "*",
        }
    ]
    inv = Inventory("1", "eu-west-3")
    ask = {"action": "s3:GetObject", "resource": "arn:aws:s3:::x/y", "resource_policy": policy}
    assert authorize(inv, allowed, **ask) is Decision.ALLOW
    assert authorize(inv, other, **ask) is Decision.DENY


def test_entre_comptes_il_faut_les_deux_accords():
    p = Principal("arn:aws:iam::1:role/a", "a", "role")
    inv = Inventory("1", "eu-west-3")
    policy = [{"Effect": "Allow", "Principal": {"AWS": p.arn}, "Action": "*", "Resource": "*"}]
    ask = {"action": "s3:GetObject", "resource": "arn:aws:s3:::x/y", "resource_policy": policy}
    assert authorize(inv, p, **ask, resource_account="1") is Decision.ALLOW
    assert authorize(inv, p, **ask, resource_account="2") is Decision.NONE
    p.statements = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
    assert authorize(inv, p, **ask, resource_account="2") is Decision.ALLOW


@pytest.fixture
def org(twin):
    return {
        name: Collector(session, twin.endpoint).collect()
        for name, session in seed_org(twin).items()
    }


def test_chemin_invisible_compte_par_compte(org, cfg):
    assert {inv.account for inv in org.values()} == {"111111111111", "222222222222"}
    assert all(analyse(inv, cfg) == [] for inv in org.values())
    paths = analyse(merge(org), cfg)
    assert [p.nodes[1:] for p in paths] == [
        ["role:ci-dev@dev", "role:deploiement@prod", "dynamodb:dossiers@prod"]
    ]
    assert plan(merge(org), cfg).remaining == []


def test_scp_limitee_a_son_compte(org, cfg):
    block = {"Statement": [{"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}]}
    org["prod"].scps = [block]
    assert analyse(merge(org), cfg)  # l'appel part de « dev » : la SCP de « prod » n'agit pas
    org["dev"].scps = [block]
    assert analyse(merge(org), cfg) == []


def test_inventaires_reunis_enregistrables(org, cfg, tmp_path):
    merge(org).save(tmp_path / "org.json")
    assert analyse(Inventory.load(tmp_path / "org.json"), cfg)


def test_meme_compte_deux_fois_refuse(org):
    with pytest.raises(ValueError, match="deux fois"):
        merge({"a": org["dev"], "b": org["dev"]})
