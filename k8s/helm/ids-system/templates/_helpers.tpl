{{/*
ids-system Helm chart helpers
*/}}

{{- define "ids.namespace" -}}
{{ .Values.global.namespace | default "ids-system" }}
{{- end }}

{{- define "ids.imagePullPolicy" -}}
{{ .Values.global.imagePullPolicy | default "IfNotPresent" }}
{{- end }}

{{- define "ids.imageRef" -}}
{{- $registry := .Values.global.imageRegistry -}}
{{- $repo := .repo -}}
{{- $tag := .tag | default "latest" -}}
{{- if $registry -}}
{{ $registry }}/{{ $repo }}:{{ $tag }}
{{- else -}}
{{ $repo }}:{{ $tag }}
{{- end -}}
{{- end }}

{{- define "ids.labels" -}}
app.kubernetes.io/managed-by: Helm
app.kubernetes.io/part-of: ids-system
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}
