# SPDX-License-Identifier: Apache-2.0

{{- define "openshell-sandboxd.name" -}}
openshell-sandboxd
{{- end -}}

{{- define "openshell-sandboxd.fullname" -}}
{{- if contains "openshell-sandboxd" .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-sandboxd" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "openshell-sandboxd.labels" -}}
app.kubernetes.io/name: {{ include "openshell-sandboxd.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "openshell-sandboxd.nodeImage" -}}
{{- $img := .Values.node.image -}}
{{- $registry := $img.registry | default (((.Values.openshell.global | default dict).image | default dict).registry | default "ghcr.io") -}}
{{- $tag := $img.tag | default .Chart.AppVersion -}}
{{- $base := printf "%s/%s" $registry $img.repository -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $base $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $base $tag -}}
{{- end -}}
{{- end -}}

{{- define "openshell-sandboxd.gatewayServiceAccountName" -}}
{{- $sa := ((.Values.openshell.serviceAccount | default dict).name) -}}
{{- if $sa -}}
{{- $sa -}}
{{- else -}}
{{- if contains "openshell" .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-openshell" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Keep the host-network health listener separate from node control. */}}
{{- define "openshell-sandboxd.healthPort" -}}
{{- $port := .Values.node.health.port | toString -}}
{{- if or (not (regexMatch "^[1-9][0-9]*$" $port)) (gt (int64 $port) 65535) -}}
{{- fail "node.health.port must be an integer from 1 to 65535" -}}
{{- end -}}
{{- if eq (int64 $port) (int64 .Values.nodeControl.port) -}}
{{- fail "node.health.port must differ from nodeControl.port" -}}
{{- end -}}
{{- $port -}}
{{- end -}}
