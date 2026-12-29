{{- define "any-secrets.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "any-secrets.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "any-secrets.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "any-secrets.usesSqlite" -}}
{{- if eq .Values.database.driver "sqlite" }}true{{ end -}}
{{- end -}}

{{/* Name of the Secret with the dict; empty when there is none. */}}
{{- define "any-secrets.dictSecret" -}}
{{- if .Values.tenantSecrets.existingSecret -}}
{{- .Values.tenantSecrets.existingSecret -}}
{{- else if .Values.tenantSecrets.tenants -}}
{{- printf "%s-tenant-secrets" (include "any-secrets.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "any-secrets.validate" -}}
{{- if not .Values.keys.secretName -}}
{{- fail "keys.secretName is required (a Secret holding the private keys of the server)" -}}
{{- end -}}
{{- if and (eq .Values.database.driver "postgres") (not .Values.secretEnv.databaseUrl.secretName) -}}
{{- fail "database.driver postgres needs secretEnv.databaseUrl.secretName (a Secret holding the database URL)" -}}
{{- end -}}
{{- if and .Values.tenantSecrets.existingSecret .Values.tenantSecrets.tenants -}}
{{- fail "set tenantSecrets.tenants or tenantSecrets.existingSecret, not both" -}}
{{- end -}}
{{- end -}}

{{- define "any-secrets.env" -}}
- name: ANY_SECRETS_DATABASE__DRIVER
  value: {{ .Values.database.driver | quote }}
- name: ANY_SECRETS_DATABASE__URL
  {{- if include "any-secrets.usesSqlite" . }}
  value: file:/data/any-secrets.db
  {{- else }}
  valueFrom:
    secretKeyRef:
      name: {{ .Values.secretEnv.databaseUrl.secretName }}
      key: {{ .Values.secretEnv.databaseUrl.key }}
  {{- end }}
{{- if .Values.database.unsafeAllowNewerSchema }}
- name: ANY_SECRETS_DATABASE__UNSAFE_ALLOW_NEWER_SCHEMA
  value: "true"
{{- end }}
{{- end -}}
