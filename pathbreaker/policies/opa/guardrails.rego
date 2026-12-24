# Garde-fous sur le plan Terraform (terraform show -json), avant tout déploiement.
# Rapides et sans contexte : ils arrêtent les erreurs évidentes. L'analyse de
# chemins, elle, juge l'ensemble du compte.
package terraform.guardrails

import rego.v1

world := {"0.0.0.0/0", "::/0"}

admin_ports := {22, 3389}

changed contains r if {
	some r in input.resource_changes
	some action in r.change.actions
	action in {"create", "update"}
}

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

policy_statements(text) := as_array(json.unmarshal(text).Statement)

deny contains msg if {
	some r in changed
	r.type == "aws_security_group"
	some rule in r.change.after.ingress
	some port in admin_ports
	rule.from_port <= port
	rule.to_port >= port
	some cidr in rule.cidr_blocks
	cidr in world
	msg := sprintf("%s : port d'administration %d ouvert au monde", [r.address, port])
}

deny contains msg if {
	some r in changed
	r.type == "aws_instance"
	not imdsv2(r)
	msg := sprintf("%s : IMDSv2 non obligatoire", [r.address])
}

imdsv2(r) if {
	some block in r.change.after.metadata_options
	block.http_tokens == "required"
}

deny contains msg if {
	some r in changed
	r.type == "aws_lambda_function_url"
	r.change.after.authorization_type == "NONE"
	msg := sprintf("%s : URL de fonction sans authentification", [r.address])
}

deny contains msg if {
	some r in changed
	r.type == "aws_iam_access_key"
	msg := sprintf("%s : clé longue durée interdite, utiliser un rôle fédéré", [r.address])
}

deny contains msg if {
	some r in changed
	r.type == "aws_iam_role"
	some stmt in policy_statements(r.change.after.assume_role_policy)
	contains(stmt.Principal.Federated, "token.actions.githubusercontent.com")
	not github_restricted(stmt)
	msg := sprintf("%s : fédération GitHub sans dépôt précis", [r.address])
}

# Il faut au moins une condition sur le sujet, et chaque valeur doit nommer
# l'organisation et le dépôt.
github_restricted(stmt) if {
	subjects := {s |
		some operator in {"StringEquals", "StringLike"}
		some s in as_array(stmt.Condition[operator]["token.actions.githubusercontent.com:sub"])
	}
	count(subjects) > 0
	every s in subjects {
		regex.match(`^repo:[^*/:]+/[^*:]+:.+$`, s)
	}
}

deny contains msg if {
	some r in changed
	r.type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"}
	some stmt in policy_statements(r.change.after.policy)
	stmt.Effect == "Allow"
	"*" in as_array(stmt.Action)
	"*" in as_array(stmt.Resource)
	msg := sprintf("%s : droits administrateur complets", [r.address])
}
