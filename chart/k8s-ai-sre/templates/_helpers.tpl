{{/*
Expand the name of the chart.
*/}}
{{- define "k8s-ai-sre.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Release-scoped full name (used for Deployment, Service, ConfigMap, etc.).
*/}}
{{- define "k8s-ai-sre.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Namespace override via .Values.namespaceOverride.
*/}}
{{- define "k8s-ai-sre.namespace" -}}
{{- default .Release.Namespace .Values.namespaceOverride -}}
{{- end -}}

{{/*
Chart label (a.b.c+release-name).
*/}}
{{- define "k8s-ai-sre.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels applied to every resource.
*/}}
{{- define "k8s-ai-sre.labels" -}}
helm.sh/chart: {{ include "k8s-ai-sre.chart" . }}
{{ include "k8s-ai-sre.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: k8s-ai-sre
platform.k8s-ai-sre.io/profile: {{ default "default" .Values.profile | quote }}
platform.k8s-ai-sre.io/target: {{ default "generic" .Values.platform.target | quote }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/*
Selector labels (subset of common labels used for pod selectors).
*/}}
{{- define "k8s-ai-sre.selectorLabels" -}}
app.kubernetes.io/name: {{ include "k8s-ai-sre.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app: {{ include "k8s-ai-sre.name" . }}
{{- end -}}

{{/*
ServiceAccount name.
*/}}
{{- define "k8s-ai-sre.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "k8s-ai-sre.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Render an image reference. If digest is set, use immutable repo@sha256 form.
Expected keys: repository, tag, digest.
*/}}
{{- define "k8s-ai-sre.imageRef" -}}
{{- $repo := required "image repository is required" .repository -}}
{{- if .digest -}}
{{- printf "%s@%s" $repo .digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default "latest" .tag) -}}
{{- end -}}
{{- end -}}

{{/*
Whether the install targets OpenShift behavior.
*/}}
{{- define "k8s-ai-sre.isOpenShift" -}}
{{- if or .Values.openshift.enabled (eq (default "generic" .Values.platform.target) "openshift") -}}true{{- end -}}
{{- end -}}
