{{/* SPDX-License-Identifier: Apache-2.0 */}}

{{- define "openshell.validateScalingProvider" -}}
{{- $root := .root -}}
{{- $a := .settings -}}
{{- $provider := get $a "provider" | default "hpa" -}}
{{- if not (has $provider (list "hpa" "keda")) -}}
{{- fail (printf "%s.provider must be hpa or keda" .scope) -}}
{{- end -}}
{{- if and (get $a "targetMemoryAverageValue") (get $a "targetMemoryUtilizationPercentage") -}}
{{- fail "choose targetMemoryAverageValue or targetMemoryUtilizationPercentage, not both" -}}
{{- end -}}
{{- if and (eq .scope "autoscaling") (get $a "targetMemoryAverageValue") -}}
{{- $memory := toString (get $a "targetMemoryAverageValue") -}}
{{- if or (not (regexMatch "^[+]?([0-9]+([.][0-9]*)?|[.][0-9]+)([KMGTPE]i|[numkMGTPE]|[eE][+-]?[0-9]+)?$" $memory)) (not (regexMatch "[1-9]" (regexFind "^[+]?[0-9.]*" $memory))) -}}
{{- fail "targetMemoryAverageValue must be a positive Kubernetes memory quantity" -}}
{{- end -}}
{{- end -}}
{{- if eq $provider "keda" -}}
{{- $min := include "openshell.wholeNumber" (get $a "minReplicas") -}}
{{- $max := include "openshell.wholeNumber" (get $a "maxReplicas") -}}
{{- if or (eq $min "") (eq $max "") (lt (int64 $min) 1) (lt (int64 $max) (int64 $min)) -}}
{{- fail (printf "%s requires positive integer minReplicas and maxReplicas >= minReplicas" .scope) -}}
{{- end -}}
{{- if or (not (include "openshell.supervisorEnabled" $root)) (include "openshell.supervisorNodeTopology" $root) -}}
{{- fail "KEDA capacity scaling requires supervisor_topology = gateway" -}}
{{- end -}}
{{- if ne (include "openshell.workloadKind" $root) "deployment" -}}
{{- fail "KEDA capacity scaling requires workload.kind = deployment" -}}
{{- end -}}
{{- if not (include "openshell.metricsEnabled" $root) -}}
{{- fail "KEDA capacity scaling requires metrics.enabled = true" -}}
{{- end -}}
{{- if not (semverCompare ">=1.34-0" $root.Capabilities.KubeVersion.Version) -}}
{{- fail "KEDA capacity scaling requires Kubernetes 1.34 or newer for configurable HPA tolerance" -}}
{{- end -}}
{{- $keda := $root.Values.keda -}}
{{- if not (regexMatch "^https?://[^[:space:]]+$" $keda.prometheus.serverAddress) -}}
{{- fail "keda.prometheus.serverAddress must be a Prometheus HTTP(S) URL" -}}
{{- end -}}
{{- range $name, $value := dict "keda.pollingInterval" $keda.pollingInterval "keda.prometheus.snapshotMaxAgeSeconds" $keda.prometheus.snapshotMaxAgeSeconds -}}
{{- $whole := include "openshell.wholeNumber" $value -}}
{{- if or (eq $whole "") (lt (int64 $whole) 1) -}}
{{- fail (printf "%s must be a positive integer" $name) -}}
{{- end -}}
{{- end -}}
{{- if or (not (has (kindOf $keda.scaleUpTolerance) (list "int" "int64" "float64"))) (lt (float64 $keda.scaleUpTolerance) 0.0) (gt (float64 $keda.scaleUpTolerance) 1.0) -}}
{{- fail "keda.scaleUpTolerance must be between 0 and 1" -}}
{{- end -}}
{{- range $name, $value := $keda.prometheus.metricLabels -}}
{{- if or (not (regexMatch "^[a-zA-Z_][a-zA-Z0-9_]*$" $name)) (has $name (list "namespace" "openshell_release" "deployment")) (not (kindIs "string" $value)) -}}
{{- fail "keda.prometheus.metricLabels requires string-valued Prometheus labels other than namespace, openshell_release, or deployment" -}}
{{- end -}}
{{- end -}}
{{- $target := include "openshell.wholeNumber" (get $a "targetCapacityUtilizationPercentage") -}}
{{- if or (eq $target "") (lt (int64 $target) 1) (gt (int64 $target) 100) -}}
{{- fail (printf "%s.targetCapacityUtilizationPercentage must be an integer between 1 and 100" .scope) -}}
{{- end -}}
{{- if get $a "metrics" -}}
{{- fail "autoscaling.metrics is supported only by the hpa provider" -}}
{{- end -}}
{{- range $name, $field := dict "cpu" "targetCPUUtilizationPercentage" "memory" "targetMemoryUtilizationPercentage" -}}
{{- with get $a $field -}}
{{- $whole := include "openshell.wholeNumber" . -}}
{{- if or (eq $whole "") (lt (int64 $whole) 1) -}}
{{- fail (printf "%s must be a positive integer" $field) -}}
{{- end -}}
{{- if ne (include "openshell.hasPositiveRequest" (dict "resources" $.resources "name" $name)) "true" -}}
{{- fail (printf "%s.%s requires a positive %s resource request" $.scope $field $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "openshell.kedaCapacityQuery" -}}
{{- $root := .root -}}
{{- $extra := "" -}}
{{- range $name, $value := $root.Values.keda.prometheus.metricLabels -}}
{{- $extra = printf "%s,%s=%q" $extra $name $value -}}
{{- end -}}
{{- $scope := printf "namespace=%q,openshell_release=%q%s" $root.Release.Namespace $root.Release.Name $extra -}}
{{- $snapshot := printf "openshell_server_supervisor_pool_snapshot_timestamp_seconds{%s}" $scope -}}
{{- $fresh := printf "((time() - %s < %v) and (%s > 0))" $snapshot $root.Values.keda.prometheus.snapshotMaxAgeSeconds $snapshot -}}
{{- $numerator := ternary "members" "allocated_slots" (eq .component "gateway") -}}
{{- $denominator := ternary "max_members_per_gateway" "max_instances_per_member" (eq .component "gateway") -}}
{{- $load := printf "max((openshell_server_supervisor_pool_%s{%s} / openshell_server_supervisor_pool_%s{%s}) and on(job, instance) %s)" $numerator $scope $denominator $scope $fresh -}}
{{- $safe := printf "min(openshell_server_supervisor_pool_downscale_safe{%s} and on(job, instance) %s)" $scope $fresh -}}
{{- $deployment := printf "namespace=%q,deployment=%q%s" $root.Release.Namespace .name $extra -}}
{{- $desiredMetric := printf "kube_deployment_spec_replicas{%s}" $deployment -}}
{{- $readyMetric := printf "kube_deployment_status_replicas_available{%s}" $deployment -}}
{{- $replicas := printf "max(%s and (time() - timestamp(%s) < %v))" $desiredMetric $desiredMetric $root.Values.keda.prometheus.snapshotMaxAgeSeconds -}}
{{- $available := printf "min(%s and (time() - timestamp(%s) < %v))" $readyMetric $readyMetric $root.Values.keda.prometheus.snapshotMaxAgeSeconds -}}
{{- $hold := printf "clamp_max((1 - %s) + (%s < bool %s), 1)" $safe $available $replicas -}}
{{- printf "clamp_min(%s, scalar(%s * %g * %s)) and on() (%s >= 0) and on() (%s >= 0) and on() (%s >= 0)" $load $replicas (divf .settings.targetCapacityUtilizationPercentage 100) $hold $replicas $available $safe -}}
{{- end }}
