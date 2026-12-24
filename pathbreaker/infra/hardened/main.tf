# État cible, contrôlé à chaque pull request : aucun chemin d'attaque connu.
module "platform" {
  source = "../modules/platform"

  web_can_assume_support  = false
  image_resize_can_deploy = false
  github_subjects         = ["repo:demo-sante/infra:environment:production"]
  contractor_access_key   = false
  imdsv2_required         = true
  ssh_open_to_world       = false
  function_url_auth       = "AWS_IAM"
}
