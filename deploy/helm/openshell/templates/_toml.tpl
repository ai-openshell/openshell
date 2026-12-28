# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
{{/*
Render gatewayConfig as TOML.

The chart deliberately treats the top-level keys as TOML table names. Nested
maps are TOML inline tables, and maps in arrays are inline-table array items.
This keeps the YAML-to-TOML boundary generic: adding a non-secret gateway
field must not require a Helm template change.
*/}}

{{/* Render a TOML key. Bare keys keep ordinary output readable. */}}
{{- define "openshell.toml.key" -}}
{{- $key := . | toString -}}
{{- if regexMatch "^[A-Za-z0-9_-]+$" $key -}}
{{- $key -}}
{{- else -}}
{{- $key | quote -}}
{{- end -}}
{{- end -}}

{{/* Render a scalar. Strings are serialized literally. */}}
{{- define "openshell.toml.scalar" -}}
{{- $value := index . 1 -}}
{{- if kindIs "string" $value -}}
{{- if regexMatch "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----" $value -}}
{{- fail "gatewayConfig must not contain an inline private key; provide it through a Secret-backed file mount" -}}
{{- end -}}
{{- if regexMatch "^[A-Za-z][A-Za-z0-9+.-]*://[^/@[:space:]]*@" $value -}}
{{- fail "gatewayConfig must not contain inline URL credentials; provide them through a Secret-backed environment variable, file, or volume" -}}
{{- end -}}
{{- $value | quote -}}
{{- else if or
    (kindIs "bool" $value)
    (kindIs "int" $value)
    (kindIs "int8" $value)
    (kindIs "int16" $value)
    (kindIs "int32" $value)
    (kindIs "int64" $value)
    (kindIs "uint" $value)
    (kindIs "uint8" $value)
    (kindIs "uint16" $value)
    (kindIs "uint32" $value)
    (kindIs "uint64" $value)
    (kindIs "float32" $value)
    (kindIs "float64" $value) -}}
{{- $value | toJson -}}
{{- else -}}
{{- fail (printf "gatewayConfig values must be strings, booleans, numbers, maps, or arrays; got %s" (kindOf $value)) -}}
{{- end -}}
{{- end -}}

{{/* Render a TOML inline table, omitting YAML null values. */}}
{{- define "openshell.toml.inlineTable" -}}
{{- $root := index . 0 -}}
{{- $table := index . 1 -}}
{{- $entries := list -}}
{{- range $key := keys $table | sortAlpha -}}
{{- $value := get $table $key -}}
{{- if ne $value nil -}}
{{- if eq $key "database_url" -}}
{{- fail "gatewayConfig must not contain database_url; provide database credentials through the chart's Secret-backed OPENSHELL_DB_URL environment variable" -}}
{{- end -}}
{{- $entry := printf "%s = %s" (include "openshell.toml.key" $key) (include "openshell.toml.value" (list $root $value)) -}}
{{- $entries = append $entries $entry -}}
{{- end -}}
{{- end -}}
{{- printf "{ %s }" (join ", " $entries) -}}
{{- end -}}

{{/* Render an array. Maps become TOML inline-table entries. */}}
{{- define "openshell.toml.array" -}}
{{- $root := index . 0 -}}
{{- $array := index . 1 -}}
{{- $entries := list -}}
{{- range $value := $array -}}
{{- if eq $value nil -}}
{{- fail "gatewayConfig arrays cannot contain null values" -}}
{{- end -}}
{{- $entries = append $entries (include "openshell.toml.value" (list $root $value)) -}}
{{- end -}}
{{- printf "[%s]" (join ", " $entries) -}}
{{- end -}}

{{/* Render any supported YAML value as TOML. */}}
{{- define "openshell.toml.value" -}}
{{- $root := index . 0 -}}
{{- $value := index . 1 -}}
{{- if kindIs "map" $value -}}
{{- include "openshell.toml.inlineTable" (list $root $value) -}}
{{- else if kindIs "slice" $value -}}
{{- include "openshell.toml.array" (list $root $value) -}}
{{- else -}}
{{- include "openshell.toml.scalar" (list $root $value) -}}
{{- end -}}
{{- end -}}

{{/* Render the top-level gatewayConfig map as deterministic TOML tables.
Top-level lists represent TOML arrays of tables and preserve their YAML order. */}}
{{- define "openshell.gatewayConfigToml" -}}
{{- $root := . -}}
{{- $config := deepCopy (.Values.gatewayConfig | default dict) -}}
{{- $openshellMeta := get $config "openshell" | default dict -}}
{{- if not (kindIs "map" $openshellMeta) -}}{{- $openshellMeta = dict -}}{{- end -}}
{{- if not (hasKey $openshellMeta "version") -}}{{- $_ := set $openshellMeta "version" 2 -}}{{- end -}}
{{- $_ := set $config "openshell" $openshellMeta -}}
{{- $gateway := get $config "openshell.gateway" | default dict -}}
{{/* Keep the Kubernetes routing default when saved values omit it or use null. */}}
{{- if or (not (hasKey $gateway "enable_gateway_service_routing")) (eq (get $gateway "enable_gateway_service_routing") nil) -}}
{{- $_ := set $gateway "enable_gateway_service_routing" false -}}
{{- end -}}
{{- if not (hasKey $gateway "name") -}}{{- $_ := set $gateway "name" (include "openshell.fullname" .) -}}{{- end -}}
{{/* The Service and probes own listener ports, so keep runtime listeners aligned. */}}
{{- $listenHost := include "openshell.listenHost" .Values.gateway.listenAddress -}}
{{- $_ := set $gateway "bind_address" (printf "%s:%v" $listenHost .Values.gateway.service.port) -}}
{{- if .Values.gateway.service.healthPort -}}{{- $_ := set $gateway "health_bind_address" (printf "%s:%v" $listenHost .Values.gateway.service.healthPort) -}}{{- else -}}{{- $_ := unset $gateway "health_bind_address" -}}{{- end -}}
{{- if include "openshell.metricsEnabled" . -}}{{- $_ := set $gateway "metrics_bind_address" (printf "%s:%v" $listenHost .Values.gateway.service.metricsPort) -}}{{- else -}}{{- $_ := unset $gateway "metrics_bind_address" -}}{{- end -}}
{{- if not (hasKey $gateway "log_level") -}}{{- $_ := set $gateway "log_level" "info" -}}{{- end -}}
{{- if not (hasKey $gateway "enable_loopback_service_http") -}}{{- $_ := set $gateway "enable_loopback_service_http" true -}}{{- end -}}
{{- if not (hasKey $gateway "enable_websocket_tunnel") -}}{{- $_ := set $gateway "enable_websocket_tunnel" false -}}{{- end -}}
{{- if not (hasKey $gateway "policy_validation_failure_mode") -}}{{- $_ := set $gateway "policy_validation_failure_mode" "fail_closed" -}}{{- end -}}
{{/* An empty hostname format means "unset"; only copy it when gatewayConfig sets it. The
     discriminator is the gateway installation name, rendered above. */}}
{{- if not (hasKey $gateway "compute_driver") -}}{{- $_ := set $gateway "compute_driver" "kubernetes" -}}{{- end -}}
{{- $serverDnsNames := .Values.pkiInitJob.serverDnsNames | default list -}}
{{- if .Values.certManager.enabled -}}{{- $serverDnsNames = .Values.certManager.serverDnsNames | default list -}}{{- end -}}
{{- if and $serverDnsNames (not (hasKey $gateway "server_sans")) -}}
{{- $_ := set $gateway "server_sans" (deepCopy $serverDnsNames) -}}
{{- end -}}
{{- $_ := set $config "openshell.gateway" $gateway -}}
{{- $gatewayJwt := get $config "openshell.gateway.gateway_jwt" | default dict -}}
{{- range $key, $value := dict "signing_key_path" "/etc/openshell-jwt/signing.pem" "public_key_path" "/etc/openshell-jwt/public.pem" "kid_path" "/etc/openshell-jwt/kid" -}}
{{- if not (hasKey $gatewayJwt $key) -}}{{- $_ := set $gatewayJwt $key $value -}}{{- end -}}
{{- end -}}
{{- if not (hasKey $gatewayJwt "gateway_id") -}}{{- $_ := set $gatewayJwt "gateway_id" (include "openshell.fullname" .) -}}{{- end -}}
{{- if not (hasKey $gatewayJwt "ttl_secs") -}}{{- $_ := set $gatewayJwt "ttl_secs" 3600 -}}{{- end -}}
{{- $_ := set $config "openshell.gateway.gateway_jwt" $gatewayJwt -}}
{{- $kubernetesCompat := include "openshell.effectiveKubernetesConfig" . | fromYaml -}}
{{- $_ := set $config "openshell.drivers.kubernetes" $kubernetesCompat -}}
{{/* Runtime children are merged above: do not extend a sealed inline table. */}}
{{- $_ := unset $config "openshell.drivers.kubernetes.sandbox_runtime" -}}
{{- $_ := unset $config "openshell.drivers.kubernetes.sandbox_runtime.app_listener" -}}
{{- if hasKey $kubernetesCompat "resource_admission" -}}
{{- $_ := set $config "openshell.drivers.kubernetes.resource_admission" (deepCopy (get $kubernetesCompat "resource_admission")) -}}
{{- end -}}
{{- $_ := unset $kubernetesCompat "resource_admission" -}}
{{- $_ := set $config "openshell.drivers.kubernetes" $kubernetesCompat -}}
{{- if not (hasKey $config "openshell.drivers.kubernetes.managed_ssh_ingress") -}}
{{- $_ := set $config "openshell.drivers.kubernetes.managed_ssh_ingress" (dict "enabled" .Values.sandbox.networkPolicy.enabled "gateway_namespace" .Release.Namespace "gateway_pod_selector" (dict "app.kubernetes.io/name" (include "openshell.name" .) "app.kubernetes.io/instance" .Release.Name)) -}}
{{- end -}}
{{- $oidcConfig := get $config "openshell.gateway.oidc" | default dict -}}
{{- $oidcIssuer := "" -}}
{{- if kindIs "map" $oidcConfig -}}{{- $oidcIssuer = dig "issuer" "" $oidcConfig -}}{{- end -}}
{{- if and (hasKey $config "openshell.gateway.oidc") (ne (toString $oidcIssuer) "") -}}
{{- if and (dig "oidc" "caConfigMapName" "" .Values.gateway) (not (hasKey $oidcConfig "ca_bundle")) -}}{{- $_ := set $oidcConfig "ca_bundle" "/etc/openshell-tls/oidc-ca/ca.crt" -}}{{- end -}}
{{- $_ := set $config "openshell.gateway.oidc" $oidcConfig -}}
{{- end -}}
{{- if (include "openshell.proxyEnabled" .) -}}
{{- $mtls := get $config "openshell.gateway.mtls_auth" | default (get $gateway "mtls_auth" | default dict) -}}
{{- if and (hasKey $mtls "discovery_enabled") (ne (get $mtls "discovery_enabled") true) -}}
{{- fail "proxy.enabled requires openshell.gateway.mtls_auth.discovery_enabled=true" -}}
{{- end -}}
{{- $_ := set $mtls "discovery_enabled" true -}}
{{- if hasKey $gateway "mtls_auth" -}}
{{- $_ := set $gateway "mtls_auth" $mtls -}}
{{- else -}}
{{- $_ := set $config "openshell.gateway.mtls_auth" $mtls -}}
{{- end -}}
{{- end -}}
{{- $ocsfConfig := get $config "openshell.gateway.ocsf_log" | default dict -}}
{{- if hasKey $config "openshell.gateway.ocsf_log" -}}
{{- if not (get $ocsfConfig "path") -}}{{- fail "server.ocsfLog.path must be set when server.ocsfLog.enabled is true" -}}{{- end -}}
{{- if not (hasKey $ocsfConfig "rotation") -}}{{- $_ := set $ocsfConfig "rotation" "daily" -}}{{- end -}}
{{- if not (has (get $ocsfConfig "rotation") (list "daily" "never")) -}}{{- fail "server.ocsfLog.rotation must be daily or never" -}}{{- end -}}
{{- if not (hasKey $ocsfConfig "queue_capacity") -}}{{- $_ := set $ocsfConfig "queue_capacity" 10000 -}}{{- end -}}
{{- if not (hasKey $ocsfConfig "queue_max_bytes") -}}{{- $_ := set $ocsfConfig "queue_max_bytes" 16777216 -}}{{- end -}}
{{- if or (lt (int (get $ocsfConfig "queue_capacity")) 1) (lt (int (get $ocsfConfig "queue_max_bytes")) 1) -}}{{- fail "server.ocsfLog.queueCapacity and queueMaxBytes must be positive" -}}{{- end -}}
{{- $_ := unset $ocsfConfig "schema_version" -}}
{{- if eq (get $ocsfConfig "rotation") "daily" -}}
{{- if not (hasKey $ocsfConfig "max_files") -}}{{- $_ := set $ocsfConfig "max_files" 7 -}}{{- end -}}
{{- if lt (int (get $ocsfConfig "max_files")) 1 -}}{{- fail "server.ocsfLog.maxFiles must be positive when rotation is daily" -}}{{- end -}}
{{- else -}}
{{- $_ := unset $ocsfConfig "max_files" -}}
{{- end -}}
{{- $_ := set $config "openshell.gateway.ocsf_log" $ocsfConfig -}}
{{- end -}}
{{- $rateRequests := int (get $gateway "grpc_rate_limit_requests" | default 0) -}}
{{- $rateWindow := int (get $gateway "grpc_rate_limit_window_seconds" | default 0) -}}
{{- if or (lt $rateRequests 0) (lt $rateWindow 0) -}}{{- fail "server.grpcRateLimit.requests and server.grpcRateLimit.windowSeconds must not be negative; they map to unsigned gateway settings" -}}{{- end -}}
{{- if and (gt $rateRequests 0) (gt $rateWindow 0) -}}
{{- if not (hasKey $gateway "grpc_rate_limit_requests") -}}{{- $_ := set $gateway "grpc_rate_limit_requests" $rateRequests -}}{{- end -}}
{{- if not (hasKey $gateway "grpc_rate_limit_window_seconds") -}}{{- $_ := set $gateway "grpc_rate_limit_window_seconds" $rateWindow -}}{{- end -}}
{{- else if or (gt $rateRequests 0) (gt $rateWindow 0) -}}{{- fail "server.grpcRateLimit requires both requests and windowSeconds to be positive to enable rate limiting, or both 0/unset to disable it" -}}{{- end -}}
{{- $_ := set $config "openshell.gateway" $gateway -}}
{{- $gatewayForCredentials := get $config "openshell.gateway" | default dict -}}
{{- $rawConfiguredCredentialDrivers := get $gatewayForCredentials "credential_drivers" -}}
{{- $hasConfiguredCredentialDrivers := and (hasKey $gatewayForCredentials "credential_drivers") (ne $rawConfiguredCredentialDrivers nil) -}}
{{- $configuredCredentialDrivers := $rawConfiguredCredentialDrivers | default list -}}
{{- if and $hasConfiguredCredentialDrivers (eq (len $configuredCredentialDrivers) 0) -}}
{{- fail "gatewayConfig.openshell.gateway.credential_drivers must select exactly one backend or be omitted/null to use the chart default" -}}
{{- end -}}
{{- if gt (len $configuredCredentialDrivers) 1 -}}
{{- fail "gatewayConfig.openshell.gateway.credential_drivers may select only one backend" -}}
{{- end -}}
{{- $_ := set $config "openshell.gateway" $gatewayForCredentials -}}
{{- $effectiveCredentialDrivers := get $gatewayForCredentials "credential_drivers" | default list -}}
{{- if has "kubernetes-secrets" $effectiveCredentialDrivers -}}
{{- $kubernetesSecretsConfig := get $config "openshell.credential_drivers.kubernetes-secrets" | default dict -}}
{{- if not (hasKey $kubernetesSecretsConfig "namespace") -}}
{{- $_ := set $kubernetesSecretsConfig "namespace" (include "openshell.credentialKubernetesSecretsNamespace" .) -}}
{{- end -}}
{{- $_ := set $config "openshell.credential_drivers.kubernetes-secrets" $kubernetesSecretsConfig -}}
{{- end -}}
{{- if has "vault" $effectiveCredentialDrivers -}}
{{- $vaultConfig := get $config "openshell.credential_drivers.vault" | default dict -}}
{{- if not (hasKey $vaultConfig "auth_method") -}}{{- $_ := set $vaultConfig "auth_method" "kubernetes" -}}{{- end -}}
{{- if not (hasKey $vaultConfig "mount") -}}{{- $_ := set $vaultConfig "mount" "secret" -}}{{- end -}}
{{- if not (hasKey $vaultConfig "kv_version") -}}{{- $_ := set $vaultConfig "kv_version" "2" -}}{{- end -}}
{{- if not (hasKey $vaultConfig "kubernetes_auth_mount") -}}{{- $_ := set $vaultConfig "kubernetes_auth_mount" "kubernetes" -}}{{- end -}}
{{- if not (hasKey $vaultConfig "service_account_token_path") -}}{{- $_ := set $vaultConfig "service_account_token_path" "/var/run/secrets/kubernetes.io/serviceaccount/token" -}}{{- end -}}
{{- $_ := set $config "openshell.credential_drivers.vault" $vaultConfig -}}
{{- end -}}
{{/* External credential drivers own their storage. Do not configure the
chart-managed encrypted database store when any driver is selected: its KEK
environment variable is intentionally not mounted in that mode. */}}
{{- $configuredGateway := get $config "openshell.gateway" | default dict -}}
{{- $configuredCredentialDrivers := get $configuredGateway "credential_drivers" | default list -}}
{{- if gt (len $configuredCredentialDrivers) 0 -}}
{{- $_ := unset $config "openshell.gateway.credential_storage" -}}
{{- else if not (hasKey $config "openshell.gateway.credential_storage") -}}
{{- $_ := set $config "openshell.gateway.credential_storage" (dict "key_encryption_key_env" (include "openshell.credentialStorageKeyEncryptionKeyEnvName" .)) -}}
{{- end -}}
{{/* Kubernetes packaging owns host aliases. Do not permit a second runtime
source to make sandbox callback hostnames disagree with the pod spec. */}}
{{- $kubernetes := get $config "openshell.drivers.kubernetes" | default dict -}}
{{- if (get ((get (.Values.gatewayConfig | default dict) "openshell.drivers.kubernetes") | default dict) "host_gateway_ip") -}}
{{- $_ := set $kubernetes "host_gateway_ip" (get ((get (.Values.gatewayConfig | default dict) "openshell.drivers.kubernetes") | default dict) "host_gateway_ip") -}}
{{- else -}}
{{- $_ := unset $kubernetes "host_gateway_ip" -}}
{{- end -}}
{{- $_ := set $config "openshell.drivers.kubernetes" $kubernetes -}}

{{/* A Vault CA is a Kubernetes resource reference, not a free-form runtime
path. Derive its mounted path only from the chart-owned ConfigMap reference. */}}
{{- $credentialDrivers := .Values.gateway.credentialDrivers | default dict -}}
{{- $vaultResources := get $credentialDrivers "vault" | default dict -}}
{{- $vaultCaConfigMapName := get $vaultResources "caConfigMapName" -}}
{{- if hasKey $config "openshell.credential_drivers.vault" -}}
{{- $vaultConfig := get $config "openshell.credential_drivers.vault" | default dict -}}
{{- $_ := unset $vaultConfig "ca_bundle" -}}
{{- if and (eq (include "openshell.credentialDriverEnabled" (list . "vault")) "true") $vaultCaConfigMapName -}}
{{- $_ := set $vaultConfig "ca_bundle" "/etc/openshell-tls/vault-ca/ca.crt" -}}
{{- end -}}
{{- $_ := set $config "openshell.credential_drivers.vault" $vaultConfig -}}
{{- end -}}

{{/* TLS resources, mounts, and their corresponding runtime fields have one
owner: server.*. Override any gatewayConfig copies before serializing TOML. */}}
{{- $gateway := get $config "openshell.gateway" | default dict -}}
{{- $_ := set $gateway "disable_tls" .Values.gateway.disableTls -}}
{{- $_ := set $config "openshell.gateway" $gateway -}}
{{- if .Values.gateway.disableTls -}}
{{- $_ := unset $config "openshell.gateway.tls" -}}
{{- $_ := unset $kubernetes "client_tls_secret_name" -}}
{{- $_ := set $config "openshell.drivers.kubernetes" $kubernetes -}}
{{- else -}}
{{- if .Values.gateway.tls.clientTlsSecretName -}}
{{- $_ := set $kubernetes "client_tls_secret_name" .Values.gateway.tls.clientTlsSecretName -}}
{{- else -}}
{{- $_ := unset $kubernetes "client_tls_secret_name" -}}
{{- end -}}
{{- $_ := set $config "openshell.drivers.kubernetes" $kubernetes -}}
{{- $gatewayTls := get $config "openshell.gateway.tls" | default dict -}}
{{- $_ := set $gatewayTls "cert_path" "/etc/openshell-tls/server/tls.crt" -}}
{{- $_ := set $gatewayTls "key_path" "/etc/openshell-tls/server/tls.key" -}}
{{- if eq (include "openshell.gatewayClientCaEnabled" .) "true" -}}
{{- $_ := set $gatewayTls "client_ca_path" "/etc/openshell-tls/client-ca/ca.crt" -}}
{{- else -}}
{{- $_ := unset $gatewayTls "client_ca_path" -}}
{{- end -}}
{{- if .Values.certManager.serverIssuerRef.name -}}
{{- $_ := set $gatewayTls "external_cert_path" "/etc/openshell-tls/server-external/tls.crt" -}}
{{- $_ := set $gatewayTls "external_key_path" "/etc/openshell-tls/server-external/tls.key" -}}
{{- $_ := set $gatewayTls "external_server_names" (deepCopy (.Values.certManager.serverDnsNames | default list)) -}}
{{- else -}}
{{- $_ := unset $gatewayTls "external_cert_path" -}}
{{- $_ := unset $gatewayTls "external_key_path" -}}
{{- $_ := unset $gatewayTls "external_server_names" -}}
{{- end -}}
{{- $_ := set $config "openshell.gateway.tls" $gatewayTls -}}
{{- end -}}
{{/* The chart owns the shared supervisor pool; see
openshell.supervisorPoolConfig. */}}
{{- $supervisorPool := include "openshell.supervisorPoolConfig" . | fromYaml -}}
{{- if $supervisorPool -}}
{{- $_ := set $config "openshell.gateway.supervisor_pool" $supervisorPool -}}
{{- end -}}
{{/* Additional destination CA trust is chart plumbing: the runtime table is
owned by the chart, not gatewayConfig. Derive it only from the chart-owned
operator ConfigMap reference. */}}
{{- $supervisorNetwork := .Values.supervisor.network | default dict -}}
{{- if get $supervisorNetwork "additionalCaConfigMapName" -}}
{{- if hasKey $config "openshell.supervisor.network" -}}
{{- fail "gatewayConfig must not define openshell.supervisor.network; the chart derives it from supervisor.network.additionalCaConfigMapName" -}}
{{- end -}}
{{- $_ := set $config "openshell.supervisor.network" (dict "additional_ca_bundle" "/etc/openshell-tls/additional-ca-source/ca.crt") -}}
{{- end -}}
{{/* Metrics TLS is opt-in and deliberately uses a separate configuration
boundary from the gateway listener so its client CA can stay independent. */}}
{{- $metrics := .Values.gateway.metrics | default dict -}}
{{- $metricsTls := get $metrics "tls" | default dict -}}
{{- if get $metricsTls "enabled" -}}
{{- if not (include "openshell.metricsEnabled" .) -}}
{{- fail "metrics.tls.enabled requires metrics.enabled=true" -}}
{{- end -}}
{{- if and (get $metricsTls "requireClientCert") (not (get $metricsTls "clientCaSecretName")) -}}
{{- fail "metrics.tls.requireClientCert requires metrics.tls.clientCaSecretName" -}}
{{- end -}}
{{- $gatewayClientCaSecretName := "" -}}
{{- if eq (include "openshell.gatewayClientCaEnabled" .) "true" -}}
{{- if or (and .Values.pkiInitJob.enabled (not .Values.certManager.enabled)) (and .Values.certManager.enabled .Values.certManager.clientCaFromServerTlsSecret) -}}
{{- $gatewayClientCaSecretName = .Values.gateway.tls.certSecretName -}}
{{- else -}}
{{- $gatewayClientCaSecretName = .Values.gateway.tls.clientCaSecretName -}}
{{- end -}}
{{- end -}}
{{- if and (get $metricsTls "clientCaSecretName") (eq (get $metricsTls "clientCaSecretName") $gatewayClientCaSecretName) -}}
{{- fail "metrics.tls.clientCaSecretName must not reuse the gateway client CA Secret" -}}
{{- end -}}
{{- if and (include "openshell.proxyEnabled" .) (eq (get $metricsTls "clientCaSecretName") (include "openshell.proxyCredentialSecret" .)) -}}
{{- fail "metrics.tls.clientCaSecretName must not reuse the proxy discovery TLS Secret" -}}
{{- end -}}
{{/* The sandbox client TLS Secret carries the gateway CA (certgen writes
ca.crt into it), so trusting it as the metrics client CA would grant sandbox
workloads scraping access even when its name differs from the client CA
Secret. */}}
{{- if and (get $metricsTls "clientCaSecretName") (eq (get $metricsTls "clientCaSecretName") .Values.gateway.tls.clientTlsSecretName) -}}
{{- fail "metrics.tls.clientCaSecretName must not reuse the gateway client TLS Secret (gateway.tls.clientTlsSecretName)" -}}
{{- end -}}
{{- $metricsTlsConfig := get $config "openshell.gateway.metrics_tls" | default dict -}}
{{- $_ := set $metricsTlsConfig "cert_path" "/etc/openshell-metrics/server/tls.crt" -}}
{{- $_ := set $metricsTlsConfig "key_path" "/etc/openshell-metrics/server/tls.key" -}}
{{- if get $metricsTls "clientCaSecretName" -}}
{{- $_ := set $metricsTlsConfig "client_ca_path" "/etc/openshell-metrics/client-ca/ca.crt" -}}
{{- else -}}
{{- $_ := unset $metricsTlsConfig "client_ca_path" -}}
{{- end -}}
{{- $_ := set $metricsTlsConfig "require_client_auth" (get $metricsTls "requireClientCert") -}}
{{- $_ := set $config "openshell.gateway.metrics_tls" $metricsTlsConfig -}}
{{- else -}}
{{- $_ := unset $config "openshell.gateway.metrics_tls" -}}
{{- end -}}
{{/* A nested YAML map and its dotted top-level table would serialize to
conflicting TOML definitions. Fail before rendering an invalid ConfigMap. */}}
{{- range $tableName := keys $config | sortAlpha -}}
{{- $fields := get $config $tableName -}}
{{- if kindIs "map" $fields -}}
{{- range $fieldName := keys $fields -}}
{{- $nestedTableName := printf "%s.%s" $tableName $fieldName -}}
{{- if hasKey $config $nestedTableName -}}
{{- fail (printf "gatewayConfig defines %q both as a nested map and a dotted top-level table; use only the dotted top-level key" $nestedTableName) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $tableName := keys $config | sortAlpha -}}
{{- $fields := get $config $tableName -}}
{{- if ne $fields nil -}}
{{- if and (not (kindIs "map" $fields)) (not (kindIs "slice" $fields)) -}}
{{- fail (printf "gatewayConfig table %q must be a map, got %s" $tableName (kindOf $fields)) -}}
{{- end -}}
{{- $header := list -}}
{{- $segments := splitList "." $tableName -}}
{{- range $index, $segment := $segments -}}
{{- if eq $segment "" -}}
{{- fail (printf "gatewayConfig table %q contains an empty TOML key segment" $tableName) -}}
{{- end -}}
{{- $header = append $header (include "openshell.toml.key" $segment) -}}
{{- end -}}
{{- if kindIs "map" $fields -}}
{{ printf "[%s]\n" (join "." $header) }}
{{- range $fieldName := keys $fields | sortAlpha }}
{{- $value := get $fields $fieldName -}}
{{- if ne $value nil }}
{{- if eq $fieldName "database_url" -}}
{{- fail "gatewayConfig must not contain database_url; provide database credentials through the chart's Secret-backed OPENSHELL_DB_URL environment variable" -}}
{{- end -}}
{{ printf "%s = %s\n" (include "openshell.toml.key" $fieldName) (include "openshell.toml.value" (list $root $value)) }}
{{- end }}
{{- end }}
{{- else -}}
{{- range $index, $entry := $fields -}}
{{- if not (kindIs "map" $entry) -}}
{{- fail (printf "gatewayConfig array-of-tables %q entry %d must be a map, got %s" $tableName $index (kindOf $entry)) -}}
{{- end -}}
{{ printf "[[%s]]\n" (join "." $header) }}
{{- range $fieldName := keys $entry | sortAlpha }}
{{- $value := get $entry $fieldName -}}
{{- if ne $value nil }}
{{- if eq $fieldName "database_url" -}}
{{- fail "gatewayConfig must not contain database_url; provide database credentials through the chart's Secret-backed OPENSHELL_DB_URL environment variable" -}}
{{- end -}}
{{ printf "%s = %s\n" (include "openshell.toml.key" $fieldName) (include "openshell.toml.value" (list $root $value)) }}
{{- end }}
{{- end }}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
