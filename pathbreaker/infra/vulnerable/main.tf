# État de départ : volontairement mal configuré. Ne jamais déployer sur un vrai compte.
module "platform" {
  source = "../modules/platform"

  web_can_assume_support  = true
  image_resize_can_deploy = true
  github_subjects         = ["repo:*"]
  contractor_access_key   = true
  imdsv2_required         = false
  ssh_open_to_world       = true
  function_url_auth       = "NONE"
}
