# SPDX-License-Identifier: MIT
# Equivalente Terraform, POR CONTA, de cfn/cx-mng-stackset-deploy-role.yaml.
#
# Observação importante sobre multi-conta:
#   O template CFN é implantado via StackSet (SERVICE_MANAGED) e cria a role
#   em TODAS as contas de uma OU automaticamente. Terraform não tem StackSet;
#   aplique este módulo UMA VEZ POR CONTA-ALVO (com o provider apontando para
#   a conta correta, via credenciais/assume-role). Para org inteira, o
#   StackSet do CloudFormation continua sendo o caminho mais simples.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.40"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  description = "Região AWS (a role IAM é global, mas o provider exige região)."
  type        = string
  default     = "us-east-1"
}

variable "pipeline_account_id" {
  description = "ID (12 dígitos) da conta que hospeda a pipeline."
  type        = string
  validation {
    condition     = can(regex("^\\d{12}$", var.pipeline_account_id))
    error_message = "pipeline_account_id deve ter exatamente 12 dígitos."
  }
}

variable "naming_convention" {
  description = "Deve ser igual ao naming_convention da pipeline."
  type        = string
  default     = "cx-mng-pipeline"
}

variable "external_id" {
  description = "Shared secret. Deve ser IGUAL ao external_id da pipeline. Gere via 'openssl rand -hex 32'."
  type        = string
  sensitive   = true
  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{16,64}$", var.external_id))
    error_message = "external_id deve ter 16-64 caracteres: alfanuméricos, hífen ou underscore."
  }
}

data "aws_caller_identity" "current" {}

resource "aws_iam_role" "deploy" {
  name        = "deploy-customer-managed-policy"
  description = "Role assumed by the pipeline to manage IAM customer-managed policies in this account."

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = [
          "arn:aws:iam::${var.pipeline_account_id}:role/${var.naming_convention}-role-validation",
          "arn:aws:iam::${var.pipeline_account_id}:role/${var.naming_convention}-customer-managed-policies",
        ]
      }
      Action = "sts:AssumeRole"
      # ExternalId como shared secret: mesmo que a conta do pipeline seja
      # comprometida, quem tiver só o ARN da role não a assume sem o ExternalId.
      Condition = {
        StringEquals = { "sts:ExternalId" = var.external_id }
      }
    }]
  })

  tags = {
    "cx-mng"    = "true"
    "ManagedBy" = "sso-pipeline"
  }
}

resource "aws_iam_role_policy" "deploy" {
  name = "customer-managed-policy-management"
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # Leitura + criação. CreatePolicy não pode ser restrito por
      # ResourceTag porque a policy (e a tag) ainda não existem no momento
      # da criação; o script passa cx-mng:true no próprio CreatePolicy
      # (ver IAMTagPolicyOnCreate abaixo).
      {
        Sid    = "IAMPolicyReadAndCreate"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicy",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "iam:GetRole",
          "iam:ListPolicies",
          "iam:ListPolicyVersions",
          "iam:ListPolicyTags",
        ]
        Resource = [
          "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/*",
          "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/deploy-customer-managed-policy",
        ]
      },
      # Ações destrutivas sobre o documento da policy. Só em policies
      # que já têm cx-mng:true. Faz do IAM (não só do script) o ponto
      # de enforcement.
      {
        Sid    = "IAMPolicyModifyOnlyTagged"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicyVersion",
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
        ]
        Resource  = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/*"
        Condition = { StringEquals = { "aws:ResourceTag/cx-mng" = "true" } }
      },
      # Tagging na criação: CreatePolicy com Tags também avalia
      # iam:TagPolicy, e nesse momento a policy ainda não tem tags, então
      # o statement restrito por ResourceTag abaixo nunca autoriza (policy
      # nova nascia sem cx-mng:true e era ignorada para sempre). Este
      # statement permite TagPolicy só quando a request traz cx-mng=true
      # E a policy ainda não tem a chave cx-mng (Null), ou seja, não vira
      # uma policy cx-mng=false existente para controle da pipeline.
      # Risco residual aceito e documentado: ainda permite taguear policy
      # pré-existente SEM tag; o IAM não tem condição que distinga isso
      # do tagging-on-creation.
      {
        Sid      = "IAMTagPolicyOnCreate"
        Effect   = "Allow"
        Action   = "iam:TagPolicy"
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/*"
        Condition = {
          StringEquals = { "aws:RequestTag/cx-mng" = "true" }
          Null         = { "aws:ResourceTag/cx-mng" = "true" }
        }
      },
      # TagPolicy: só em policies cx-mng:true e sem permitir que a
      # própria chamada mude a tag de propriedade. Se a request
      # trouxer o key `cx-mng`, o valor TEM que ser "true"; se
      # omitir o key, a tag existente é preservada pelas semânticas
      # de merge do TagPolicy.
      {
        Sid      = "IAMTagPolicyOnlyPreservingOwnership"
        Effect   = "Allow"
        Action   = "iam:TagPolicy"
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/*"
        Condition = {
          StringEquals         = { "aws:ResourceTag/cx-mng" = "true" }
          StringEqualsIfExists = { "aws:RequestTag/cx-mng" = "true" }
        }
      },
      # UntagPolicy: só em policies cx-mng:true e nunca podendo
      # remover a própria tag `cx-mng` (via aws:TagKeys).
      {
        Sid      = "IAMUntagPolicyExceptOwnership"
        Effect   = "Allow"
        Action   = "iam:UntagPolicy"
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/*"
        Condition = {
          StringEquals                   = { "aws:ResourceTag/cx-mng" = "true" }
          "ForAllValues:StringNotEquals" = { "aws:TagKeys" = ["cx-mng"] }
        }
      },
    ]
  })
}

output "deploy_role_arn" {
  description = "ARN da role de deploy criada nesta conta."
  value       = aws_iam_role.deploy.arn
}
