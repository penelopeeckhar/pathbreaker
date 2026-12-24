# Chaque variable porte une décision de sécurité. Les deux environnements
# (vulnerable, hardened) appellent le même module avec des valeurs différentes.

variable "web_can_assume_support" {
  description = "Le serveur web peut-il prendre le rôle du support ?"
  type        = bool
}

variable "image_resize_can_deploy" {
  description = "La fonction image-resize peut-elle créer d'autres fonctions (iam:PassRole) ?"
  type        = bool
}

variable "github_subjects" {
  description = "Sujets OIDC GitHub autorisés à prendre le rôle ci-deploy"
  type        = list(string)
}

variable "contractor_access_key" {
  description = "Créer une clé longue durée pour le prestataire ?"
  type        = bool
}

variable "imdsv2_required" {
  description = "Refuser IMDSv1 sur les instances"
  type        = bool
}

variable "ssh_open_to_world" {
  description = "Ouvrir le port 22 à tout Internet"
  type        = bool
}

variable "function_url_auth" {
  description = "Authentification de l'URL de image-resize"
  type        = string
  validation {
    condition     = contains(["NONE", "AWS_IAM"], var.function_url_auth)
    error_message = "Valeurs possibles : NONE ou AWS_IAM."
  }
}

variable "ami_id" {
  description = "Image des instances (fictive sur le jumeau)"
  type        = string
  default     = "ami-12c6146b"
}
