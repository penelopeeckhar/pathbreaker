package terraform.guardrails_test

import data.terraform.guardrails
import rego.v1

plan(type, after) := {"resource_changes": [{
	"address": "test.x",
	"type": type,
	"change": {"actions": ["create"], "after": after},
}]}

github_role(condition) := {"assume_role_policy": json.marshal({"Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": condition,
}]})}

subject(value) := {"StringLike": {"token.actions.githubusercontent.com:sub": value}}

ingress(from, to, cidr) := {"ingress": [{"from_port": from, "to_port": to, "cidr_blocks": [cidr]}]}

test_ssh_ouvert_refuse if {
	count(guardrails.deny) == 1 with input as plan("aws_security_group", ingress(22, 22, "0.0.0.0/0"))
}

test_plage_contenant_ssh_refusee if {
	count(guardrails.deny) > 0 with input as plan("aws_security_group", ingress(0, 65535, "0.0.0.0/0"))
}

test_https_public_accepte if {
	count(guardrails.deny) == 0 with input as plan("aws_security_group", ingress(443, 443, "0.0.0.0/0"))
}

test_ssh_interne_accepte if {
	count(guardrails.deny) == 0 with input as plan("aws_security_group", ingress(22, 22, "10.0.0.0/8"))
}

test_imdsv1_refuse if {
	count(guardrails.deny) == 1 with input as plan("aws_instance", {"metadata_options": [{"http_tokens": "optional"}]})
}

test_imdsv2_accepte if {
	count(guardrails.deny) == 0 with input as plan("aws_instance", {"metadata_options": [{"http_tokens": "required"}]})
}

test_url_publique_refusee if {
	count(guardrails.deny) == 1 with input as plan("aws_lambda_function_url", {"authorization_type": "NONE"})
}

test_cle_longue_duree_refusee if {
	count(guardrails.deny) == 1 with input as plan("aws_iam_access_key", {"user": "x"})
}

test_oidc_ouvert_refuse if {
	count(guardrails.deny) == 1 with input as plan("aws_iam_role", github_role(subject(["repo:*"])))
}

test_oidc_sans_sujet_refuse if {
	count(guardrails.deny) == 1 with input as plan("aws_iam_role", github_role({"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}))
}

test_oidc_precis_accepte if {
	count(guardrails.deny) == 0 with input as plan("aws_iam_role", github_role(subject(["repo:demo-sante/infra:environment:production"])))
}

test_admin_refuse if {
	doc := json.marshal({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})
	count(guardrails.deny) == 1 with input as plan("aws_iam_role_policy", {"policy": doc})
}

test_suppression_ignoree if {
	count(guardrails.deny) == 0 with input as {"resource_changes": [{
		"address": "test.x",
		"type": "aws_iam_access_key",
		"change": {"actions": ["delete"], "after": null},
	}]}
}
