{{/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
SPDX-License-Identifier: Apache-2.0 */}}
{{/* One-way compatibility adapter: copy deprecated inputs onto canonical paths. Helpers read canonical values only. */}}

{{/* Merge explicit overrides without Sprig's truthiness fallback. Empty maps leave existing nested keys (Helm merge). Canonical empty maps still replace at the alias write site. */}}
{{- define "openshell.values.overlay" -}}
{{- $dst := index . 0 -}}
{{- range $key, $value := index . 1 -}}
  {{- if eq $value nil -}}
    {{- $_ := unset $dst $key -}}
  {{- else if and (kindIs "map" $value) (kindIs "map" (get $dst $key)) -}}
    {{- if gt (len $value) 0 -}}
      {{- include "openshell.values.overlay" (list (get $dst $key) $value) -}}
    {{- end -}}
  {{- else -}}
    {{- $_ := set $dst $key (deepCopy $value) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "openshell.values.read" -}}
{{- $value := index . 0 -}}
{{- $found := true -}}
{{- range splitList "." (index . 1) -}}
  {{- if and (kindIs "map" $value) (hasKey $value .) -}}
    {{- $value = get $value . -}}
  {{- else -}}
    {{- $found = false -}}
    {{- $value = dict -}}
  {{- end -}}
{{- end -}}
{{- dict "found" (and $found (ne $value nil)) "value" $value | toJson -}}
{{- end -}}

{{- define "openshell.values.write" -}}
{{- $dst := index . 0 -}}
{{- $parts := splitList "." (index . 1) -}}
{{- range initial $parts -}}
  {{- if not (kindIs "map" (get $dst .)) -}}{{- $_ := set $dst . dict -}}{{- end -}}
  {{- $dst = get $dst . -}}
{{- end -}}
{{- $_ := set $dst (last $parts) (index . 2) -}}
{{- end -}}

{{- define "openshell.values.unset" -}}
{{- $dst := index . 0 -}}
{{- $parts := splitList "." (index . 1) -}}
{{- if eq (len $parts) 1 -}}
  {{- $_ := unset $dst (index $parts 0) -}}
{{- else -}}
  {{- range initial $parts -}}
    {{- if not (kindIs "map" (get $dst .)) -}}{{- $_ := set $dst . dict -}}{{- end -}}
    {{- $dst = get $dst . -}}
  {{- end -}}
  {{- $_ := unset $dst (last $parts) -}}
{{- end -}}
{{- end -}}

{{- define "openshell.resolveValues" -}}
{{- if not (hasKey . "_openshellResolved") -}}
{{- $_ := set . "_openshellResolved" true -}}
{{- $raw := deepCopy .Values -}}
{{- $effective := .Files.Get "files/compatibility-defaults.yaml" | fromYaml -}}
{{- include "openshell.values.overlay" (list $effective $raw) -}}
{{- $aliases := .Files.Get "files/value-aliases.yaml" | fromYaml -}}
{{- $runtimeAliases := .Files.Get "files/runtime-aliases.yaml" | fromYaml -}}
{{- $warnings := list -}}
{{- range $legacy := keys $aliases | sortAlpha -}}
  {{- $canonical := get $aliases $legacy -}}
  {{- $old := include "openshell.values.read" (list $raw $legacy) | fromJson -}}
  {{- if $old.found -}}
    {{- $warnings = append $warnings (printf "%s -> %s" $legacy $canonical) -}}
  {{- end -}}
  {{- $resolved := include "openshell.values.read" (list $effective $legacy) | fromJson -}}
  {{- $new := include "openshell.values.read" (list $raw $canonical) | fromJson -}}
  {{- if $new.found -}}
    {{- if and (kindIs "map" $new.value) (gt (len $new.value) 0) (kindIs "map" $resolved.value) -}}
      {{- include "openshell.values.overlay" (list $resolved.value $new.value) -}}
    {{- else -}}
      {{- $_ := set $resolved "value" $new.value -}}
    {{- end -}}
  {{- end -}}
  {{- include "openshell.values.write" (list $effective $canonical $resolved.value) -}}
{{- end -}}
{{- $gatewayConfig := get $effective "gatewayConfig" | default dict -}}
{{- if not (kindIs "map" $gatewayConfig) -}}{{- $gatewayConfig = dict -}}{{- end -}}
{{- $rawGatewayConfig := dict -}}
{{- if and (hasKey $raw "gatewayConfig") (kindIs "map" (get $raw "gatewayConfig")) -}}
  {{- $rawGatewayConfig = get $raw "gatewayConfig" -}}
{{- end -}}
{{- $legacyNumericFields := dict "queue_capacity" true "queue_max_bytes" true "max_files" true "grpc_rate_limit_requests" true "grpc_rate_limit_window_seconds" true -}}
{{- $rawServer := get $raw "server" | default dict -}}
{{- $rawOcsf := get $rawServer "ocsfLog" | default dict -}}
{{- $explicitEmptyOcsf := and (hasKey $rawGatewayConfig "openshell.gateway.ocsf_log") (kindIs "map" (get $rawGatewayConfig "openshell.gateway.ocsf_log")) (eq (len (get $rawGatewayConfig "openshell.gateway.ocsf_log")) 0) -}}
{{- $ocsfEnabled := and (not $explicitEmptyOcsf) (kindIs "map" $rawOcsf) (kindIs "bool" (get $rawOcsf "enabled")) (get $rawOcsf "enabled") -}}
{{- $oidcIssuer := include "openshell.values.read" (list $raw "server.oidc.issuer") | fromJson -}}
{{- $oidcActive := and $oidcIssuer.found (kindIs "string" $oidcIssuer.value) (ne (toString $oidcIssuer.value) "") -}}
{{- $otlpEndpoint := include "openshell.values.read" (list $raw "server.otlp.endpoint") | fromJson -}}
{{- $otlpActive := and $otlpEndpoint.found (kindIs "string" $otlpEndpoint.value) (ne (toString $otlpEndpoint.value) "") -}}
{{- $rawVaultEnabled := include "openshell.values.read" (list $raw "server.credentialDrivers.vault.enabled") | fromJson -}}
{{- $vaultActive := and $rawVaultEnabled.found (kindIs "bool" $rawVaultEnabled.value) $rawVaultEnabled.value -}}
{{- range $legacy, $target := $runtimeAliases -}}
  {{- $rawTable := get $rawGatewayConfig $target.table -}}
  {{- $explicitEmptyTable := and (kindIs "map" $rawGatewayConfig) (hasKey $rawGatewayConfig $target.table) (kindIs "map" $rawTable) (eq (len $rawTable) 0) -}}
  {{- if or (not (hasPrefix "server.ocsfLog." $legacy)) $ocsfEnabled -}}
  {{- $oldRaw := include "openshell.values.read" (list $raw $legacy) | fromJson -}}
  {{- $emptyString := and $oldRaw.found (kindIs "string" $oldRaw.value) (eq (toString $oldRaw.value) "") -}}
  {{- $inactiveLegacy := or (and (hasPrefix "server.oidc." $legacy) (not $oidcActive)) (and (hasPrefix "server.otlp." $legacy) (not $otlpActive)) (and (hasPrefix "server.credentialDrivers.vault." $legacy) (not $vaultActive)) -}}
  {{- if and $oldRaw.found (not $emptyString) (not $inactiveLegacy) (not $explicitEmptyTable) -}}
    {{- $warnings = append $warnings (printf "%s -> gatewayConfig[%q].%s" $legacy $target.table $target.field) -}}
    {{- $table := get $gatewayConfig $target.table | default dict -}}
    {{- if not (kindIs "map" $table) -}}{{- $table = dict -}}{{- end -}}
    {{- if or (not (hasKey $table $target.field)) (eq (get $table $target.field) nil) -}}
      {{- $copied := $oldRaw.value -}}
      {{- if hasKey $legacyNumericFields $target.field -}}
        {{- $copied = int $oldRaw.value -}}
      {{- end -}}
      {{- $_ := set $table $target.field $copied -}}
      {{- $_ := set $gatewayConfig $target.table $table -}}
    {{- end -}}
  {{- end -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $raw "server" -}}
  {{- $warnings = append $warnings "server -> component deployment values or gatewayConfig; see the migration reference for backend selection and OCSF enablement" -}}
{{- end -}}
{{- if and (kindIs "map" $rawOcsf) (hasKey $rawOcsf "schemaVersion") (ne (get $rawOcsf "schemaVersion") nil) (ne (toString (get $rawOcsf "schemaVersion")) "") -}}
  {{- $warnings = append $warnings "server.ocsfLog.schemaVersion is ignored; the gateway emits native OCSF 1.8.0 and has no replacement" -}}
{{- end -}}
{{- if $ocsfEnabled -}}
  {{- $warnings = append $warnings "server.ocsfLog.enabled -> gatewayConfig[\"openshell.gateway.ocsf_log\"]" -}}
  {{- $ocsf := get $gatewayConfig "openshell.gateway.ocsf_log" | default dict -}}
  {{- if not (kindIs "map" $ocsf) -}}{{- $ocsf = dict -}}{{- end -}}
  {{- if or (not (hasKey $ocsf "path")) (eq (get $ocsf "path") nil) -}}
    {{- $path := "/tmp/gateway-ocsf.jsonl" -}}
    {{- if and (hasKey $rawOcsf "path") (ne (get $rawOcsf "path") nil) -}}{{- $path = get $rawOcsf "path" -}}{{- end -}}
    {{- $_ := set $ocsf "path" $path -}}
  {{- end -}}
  {{- if not (get $ocsf "path") -}}{{- fail "server.ocsfLog.path must be set when server.ocsfLog.enabled is true" -}}{{- end -}}
  {{- if or (not (hasKey $ocsf "rotation")) (eq (get $ocsf "rotation") nil) -}}
    {{- $_ := set $ocsf "rotation" (get $rawOcsf "rotation" | default "daily") -}}
  {{- end -}}
  {{- if not (has (get $ocsf "rotation") (list "daily" "never")) -}}{{- fail "server.ocsfLog.rotation must be daily or never" -}}{{- end -}}
  {{- if or (not (hasKey $ocsf "queue_capacity")) (eq (get $ocsf "queue_capacity") nil) -}}
    {{- $queueCapacity := 10000 -}}
    {{- if and (hasKey $rawOcsf "queueCapacity") (ne (get $rawOcsf "queueCapacity") nil) -}}{{- $queueCapacity = get $rawOcsf "queueCapacity" -}}{{- end -}}
    {{- $_ := set $ocsf "queue_capacity" (int $queueCapacity) -}}
  {{- end -}}
  {{- if or (not (hasKey $ocsf "queue_max_bytes")) (eq (get $ocsf "queue_max_bytes") nil) -}}
    {{- $queueMaxBytes := 16777216 -}}
    {{- if and (hasKey $rawOcsf "queueMaxBytes") (ne (get $rawOcsf "queueMaxBytes") nil) -}}{{- $queueMaxBytes = get $rawOcsf "queueMaxBytes" -}}{{- end -}}
    {{- $_ := set $ocsf "queue_max_bytes" (int $queueMaxBytes) -}}
  {{- end -}}
  {{- if or (lt (int (get $ocsf "queue_capacity")) 1) (lt (int (get $ocsf "queue_max_bytes")) 1) -}}{{- fail "server.ocsfLog.queueCapacity and queueMaxBytes must be positive" -}}{{- end -}}
  {{- if eq (get $ocsf "rotation") "daily" -}}
    {{- if or (not (hasKey $ocsf "max_files")) (eq (get $ocsf "max_files") nil) -}}
      {{- $maxFiles := 7 -}}
      {{- if and (hasKey $rawOcsf "maxFiles") (ne (get $rawOcsf "maxFiles") nil) -}}{{- $maxFiles = get $rawOcsf "maxFiles" -}}{{- end -}}
      {{- $_ := set $ocsf "max_files" (int $maxFiles) -}}
    {{- end -}}
    {{- if lt (int (get $ocsf "max_files")) 1 -}}{{- fail "server.ocsfLog.maxFiles must be positive when rotation is daily" -}}{{- end -}}
  {{- end -}}
  {{- $_ := set $gatewayConfig "openshell.gateway.ocsf_log" $ocsf -}}
{{- end -}}
{{- $rawDrivers := get $rawServer "credentialDrivers" | default dict -}}
{{- $rawK8sSecrets := get $rawDrivers "kubernetesSecrets" | default dict -}}
{{- $rawVault := get $rawDrivers "vault" | default dict -}}
{{- $gatewayTable := get $gatewayConfig "openshell.gateway" | default dict -}}
{{- if not (kindIs "map" $gatewayTable) -}}{{- $gatewayTable = dict -}}{{- end -}}
{{- if and (or (and (kindIs "bool" (get $rawK8sSecrets "enabled")) (get $rawK8sSecrets "enabled")) (and (kindIs "bool" (get $rawVault "enabled")) (get $rawVault "enabled"))) (or (not (hasKey $gatewayTable "credential_drivers")) (eq (get $gatewayTable "credential_drivers") nil)) -}}
  {{- if and (kindIs "bool" (get $rawK8sSecrets "enabled")) (get $rawK8sSecrets "enabled") (kindIs "bool" (get $rawVault "enabled")) (get $rawVault "enabled") -}}
    {{- fail "only one external server.credentialDrivers backend can be enabled at a time; migrate to gatewayConfig.openshell.gateway.credential_drivers" -}}
  {{- else if and (kindIs "bool" (get $rawK8sSecrets "enabled")) (get $rawK8sSecrets "enabled") -}}
    {{- $warnings = append $warnings "server.credentialDrivers.kubernetesSecrets.enabled -> gatewayConfig[\"openshell.gateway\"].credential_drivers" -}}
    {{- $_ := set $gatewayTable "credential_drivers" (list "kubernetes-secrets") -}}
  {{- else -}}
    {{- $warnings = append $warnings "server.credentialDrivers.vault.enabled -> gatewayConfig[\"openshell.gateway\"].credential_drivers" -}}
    {{- $_ := set $gatewayTable "credential_drivers" (list "vault") -}}
  {{- end -}}
  {{- $_ := set $gatewayConfig "openshell.gateway" $gatewayTable -}}
{{- end -}}
{{- $oidcSkipEmpty := dict "roles_claim" true "admin_role" true "user_role" true "scopes_claim" true -}}
{{- $explicitEmptyOidc := and (hasKey $rawGatewayConfig "openshell.gateway.oidc") (kindIs "map" (get $rawGatewayConfig "openshell.gateway.oidc")) (eq (len (get $rawGatewayConfig "openshell.gateway.oidc")) 0) -}}
{{- if and (not $explicitEmptyOidc) (hasKey $gatewayConfig "openshell.gateway.oidc") -}}
  {{- range $legacy, $target := $runtimeAliases -}}
    {{- if hasPrefix "server.oidc." $legacy -}}
      {{- $fromEffective := include "openshell.values.read" (list $effective $legacy) | fromJson -}}
      {{- if $fromEffective.found -}}
        {{- $table := get $gatewayConfig $target.table | default dict -}}
        {{- if not (kindIs "map" $table) -}}{{- $table = dict -}}{{- end -}}
        {{- if or (not (hasKey $table $target.field)) (eq (get $table $target.field) nil) -}}
          {{- if or (not (hasKey $oidcSkipEmpty $target.field)) (get $fromEffective "value") -}}
            {{- $_ := set $table $target.field $fromEffective.value -}}
            {{- $_ := set $gatewayConfig $target.table $table -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $selectedDrivers := get $gatewayTable "credential_drivers" | default list -}}
{{- $vaultSkipEmpty := dict "token_path" true "timeout_secs" true -}}
{{- $explicitEmptyVault := and (hasKey $rawGatewayConfig "openshell.credential_drivers.vault") (kindIs "map" (get $rawGatewayConfig "openshell.credential_drivers.vault")) (eq (len (get $rawGatewayConfig "openshell.credential_drivers.vault")) 0) -}}
{{- if and (not $explicitEmptyVault) (has "vault" $selectedDrivers) -}}
  {{- range $legacy, $target := $runtimeAliases -}}
    {{- if hasPrefix "server.credentialDrivers.vault." $legacy -}}
      {{- $fromEffective := include "openshell.values.read" (list $effective $legacy) | fromJson -}}
      {{- if $fromEffective.found -}}
        {{- $table := get $gatewayConfig $target.table | default dict -}}
        {{- if not (kindIs "map" $table) -}}{{- $table = dict -}}{{- end -}}
        {{- if or (not (hasKey $table $target.field)) (eq (get $table $target.field) nil) -}}
          {{- if or (not (hasKey $vaultSkipEmpty $target.field)) (get $fromEffective "value") -}}
            {{- $_ := set $table $target.field $fromEffective.value -}}
            {{- $_ := set $gatewayConfig $target.table $table -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- range $legacy, $target := $runtimeAliases -}}
  {{- $rawTable := get $rawGatewayConfig $target.table -}}
  {{- if and (hasKey $rawGatewayConfig $target.table) (kindIs "map" $rawTable) (eq (len $rawTable) 0) -}}
    {{- $_ := unset $gatewayConfig $target.table -}}
  {{- end -}}
{{- end -}}
{{- $_ := set $effective "gatewayConfig" $gatewayConfig -}}
{{- $canonVaultCa := include "openshell.values.read" (list $raw "gateway.credentialDrivers.vault.caConfigMapName") | fromJson -}}
{{- $topVaultCa := include "openshell.values.read" (list $raw "credentialDrivers.vault.caConfigMapName") | fromJson -}}
{{- $serverVaultCa := include "openshell.values.read" (list $raw "server.credentialDrivers.vault.caConfigMapName") | fromJson -}}
{{- $vaultCa := dict -}}
{{- if $canonVaultCa.found -}}
  {{- $_ := set $vaultCa "value" $canonVaultCa.value -}}
{{- else if and $topVaultCa.found (kindIs "string" $topVaultCa.value) (ne (toString $topVaultCa.value) "") -}}
  {{- $_ := set $vaultCa "value" $topVaultCa.value -}}
{{- else if $serverVaultCa.found -}}
  {{- $_ := set $vaultCa "value" $serverVaultCa.value -}}
{{- end -}}
{{- if hasKey $vaultCa "value" -}}
  {{- include "openshell.values.write" (list $effective "gateway.credentialDrivers.vault.caConfigMapName" (get $vaultCa "value")) -}}
{{- end -}}
{{- if and (gt (len $warnings) 0) (semverCompare ">=0.2.0-0" .Chart.Version) -}}
  {{- fail (printf "Deprecated Helm values were removed in chart 0.2.0: %s. Migrate stored values with helm get values, then upgrade --reset-values -f migrated-values.yaml." (join "; " $warnings)) -}}
{{- end -}}
{{- $_ := set . "_openshellValueWarnings" $warnings -}}
{{- range $legacy := keys $aliases | sortAlpha -}}
  {{- include "openshell.values.unset" (list $effective $legacy) -}}
{{- end -}}
{{- $_ := unset $effective "server" -}}
{{- $supervisor := get $effective "supervisor" | default dict -}}
{{- if not (kindIs "map" $supervisor) -}}{{- $supervisor = dict -}}{{- end -}}
{{- $supervisorSA := get $supervisor "serviceAccount" -}}
{{- if not (kindIs "map" $supervisorSA) -}}{{- $supervisorSA = dict -}}{{- end -}}
{{- if not (hasKey $supervisorSA "create") -}}{{- $_ := set $supervisorSA "create" true -}}{{- end -}}
{{- if not (hasKey $supervisorSA "name") -}}{{- $_ := set $supervisorSA "name" "" -}}{{- end -}}
{{- if not (hasKey $supervisorSA "annotations") -}}{{- $_ := set $supervisorSA "annotations" (dict) -}}{{- end -}}
{{- if not (hasKey $supervisorSA "labels") -}}{{- $_ := set $supervisorSA "labels" (dict) -}}{{- end -}}
{{- if not (hasKey $supervisorSA "automountServiceAccountToken") -}}{{- $_ := set $supervisorSA "automountServiceAccountToken" false -}}{{- end -}}
{{- $_ := set $supervisor "serviceAccount" $supervisorSA -}}
{{- if not (kindIs "map" (get $supervisor "podLifecycle")) -}}
  {{- $_ := set $supervisor "podLifecycle" (dict "terminationGracePeriodSeconds" 60) -}}
{{- end -}}
{{- if not (kindIs "map" (get $supervisor "securityContext")) -}}
  {{- $_ := set $supervisor "securityContext" (dict "allowPrivilegeEscalation" false "readOnlyRootFilesystem" true "capabilities" (dict "drop" (list "ALL"))) -}}
{{- end -}}
{{- $_ := set $effective "supervisor" $supervisor -}}
{{- $_ := set . "Values" $effective -}}
{{- if eq (dig "serviceAccount" "automountServiceAccountToken" false .Values.supervisor) true -}}
  {{- fail "supervisor.serviceAccount.automountServiceAccountToken must remain false: supervisors use a scoped projected identity token" -}}
{{- end -}}
{{- if eq (dig "serviceAccount" "automountServiceAccountToken" false .Values.sandbox) true -}}
  {{- fail "sandbox.serviceAccount.automountServiceAccountToken must remain false: sandbox workloads use a scoped projected bootstrap token" -}}
{{- end -}}
{{- end -}}
{{- end -}}
