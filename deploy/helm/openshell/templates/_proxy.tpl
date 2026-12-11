# SPDX-License-Identifier: Apache-2.0

{{- define "openshell.proxyEnabled" -}}
{{- $proxy := .Values.proxy | default dict -}}
{{- if and (hasKey $proxy "enabled") (not (kindIs "bool" $proxy.enabled)) -}}
{{- fail "proxy.enabled must be a boolean" -}}
{{- end -}}
{{- if $proxy.enabled -}}true{{- end -}}
{{- end -}}

{{- define "openshell.proxyIssuerPodSpec" -}}
restartPolicy: Never
serviceAccountName: {{ include "openshell.proxyIssuerName" . }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
containers:
  - name: credentials
    image: {{ include "openshell.image" . | quote }}
    imagePullPolicy: {{ .Values.gateway.image.pullPolicy | default .Values.global.image.pullPolicy }}
    command: [/usr/local/bin/openshell-gateway]
    args:
      - reconcile-discovery-credentials
      - --credential-secret-name={{ include "openshell.proxyCredentialSecret" . }}
      - --grants-secret-name={{ include "openshell.proxyGrantsSecret" . }}
      - --client-ca-source-secret={{ include "openshell.proxySourceClientCaSecret" . }}
      {{- if eq (include "openshell.proxyCredentialMode" .) "builtin" }}
      - --issuer-secret-name={{ include "openshell.proxyCaSecret" . }}
      {{- else }}
      - --external-certificate
      {{- end }}
      - --certificate-duration-secs={{ .Values.proxy.credentials.certificateDurationSecs }}
      - --renew-before-secs={{ .Values.proxy.credentials.renewBeforeSecs }}
      {{- if .Values.proxy.discovery.allWorkspaces }}
      - --all-workspaces
      {{- else }}
      {{- range .Values.proxy.discovery.workspaces }}
      - {{ printf "--workspace=%s" . | quote }}
      {{- end }}
      {{- end }}
    env:
      - name: POD_NAMESPACE
        valueFrom:
          fieldRef:
            fieldPath: metadata.namespace
    securityContext:
      {{- mergeOverwrite (deepCopy .Values.pkiInitJob.securityContext) (dict "readOnlyRootFilesystem" true) | toYaml | nindent 6 }}
    resources:
      requests:
        cpu: 50m
        memory: 64Mi
      limits:
        cpu: 500m
        memory: 256Mi
    volumeMounts:
      - name: tmp
        mountPath: /tmp
volumes:
  - name: tmp
    emptyDir:
      medium: Memory
      sizeLimit: 16Mi
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "openshell.proxyName" -}}
{{- printf "%s-proxy" (include "openshell.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "openshell.proxySelectorLabels" -}}
app.kubernetes.io/name: {{ printf "%s-proxy" (include "openshell.name" .) | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: proxy
{{- end -}}

{{- define "openshell.proxyLabels" -}}
{{- $labels := include "openshell.labels" . | fromYaml -}}
{{- range $key, $value := (include "openshell.proxySelectorLabels" . | fromYaml) -}}
{{- $_ := set $labels $key $value -}}
{{- end -}}
{{- toYaml $labels -}}
{{- end -}}

{{- define "openshell.proxyIssuerName" -}}
{{- printf "%s-issuer" (include "openshell.proxyName" .) | trunc 52 | trimSuffix "-" -}}
{{- end -}}

{{- define "openshell.proxyCredentialMode" -}}
{{- if eq .Values.proxy.credentials.mode "auto" -}}
{{- ternary "cert-manager" "builtin" .Values.certManager.enabled -}}
{{- else -}}
{{- .Values.proxy.credentials.mode -}}
{{- end -}}
{{- end -}}

{{- define "openshell.proxyCredentialSecret" -}}
{{- if eq (include "openshell.proxyCredentialMode" .) "existing" -}}
{{- required "proxy.credentials.existingSecretName is required in existing mode" .Values.proxy.credentials.existingSecretName -}}
{{- else -}}
{{- printf "%s-client" (include "openshell.proxyName" .) -}}
{{- end -}}
{{- end -}}

{{- define "openshell.proxyGrantsSecret" -}}
{{- if eq (include "openshell.proxyCredentialMode" .) "existing" -}}
{{- required "proxy.credentials.existingGrantsSecretName is required in existing mode" .Values.proxy.credentials.existingGrantsSecretName -}}
{{- else -}}
{{- printf "%s-grants" (include "openshell.proxyName" .) -}}
{{- end -}}
{{- end -}}

{{- define "openshell.proxyCaSecret" -}}
{{- printf "%s-ca" (include "openshell.proxyName" .) -}}
{{- end -}}

{{- define "openshell.proxySourceClientCaSecret" -}}
{{- if or (and .Values.pkiInitJob.enabled (not .Values.certManager.enabled)) (and .Values.certManager.enabled .Values.certManager.clientCaFromServerTlsSecret) -}}
{{- .Values.server.tls.certSecretName -}}
{{- else -}}
{{- .Values.server.tls.clientCaSecretName -}}
{{- end -}}
{{- end -}}

{{- define "openshell.proxyGatewayCaSecret" -}}
{{- .Values.proxy.discovery.gatewayCaSecretName | default .Values.server.tls.certSecretName -}}
{{- end -}}

{{- define "openshell.proxyImage" -}}
{{- $image := .Values.proxy.image -}}
{{- $registry := $image.registry | default .Values.global.image.registry -}}
{{- $repository := ternary (printf "%s/%s" $registry $image.repository) $image.repository (ne $registry "") -}}
{{- if $image.digest -}}
{{- printf "%s@%s" $repository $image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repository ($image.tag | default .Values.global.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "openshell.proxyGatewayName" -}}
{{- .Values.proxy.gateway.name | default (printf "%s-apps" (include "openshell.fullname" .)) -}}
{{- end -}}

{{- define "openshell.proxyDomain" -}}
{{- $app := include "openshell.appListenerConfig" . | fromYaml -}}
{{- $origin := urlParse (required "proxy.enabled requires supervisor app_listener.base_url" (get $app "base_url")) -}}
{{- if or (ne $origin.scheme "https") (not $origin.hostname) $origin.userinfo $origin.query $origin.fragment (not (has $origin.path (list "" "/"))) -}}
{{- fail "proxy.enabled requires an HTTPS app_listener.base_url origin" -}}
{{- end -}}
{{- $origin.hostname -}}
{{- end -}}

{{- define "openshell.validateProxy" -}}
{{- if (include "openshell.proxyEnabled" .) -}}
{{- $app := include "openshell.appListenerConfig" . | fromYaml -}}
{{- if or (not (include "openshell.supervisorEnabled" .)) (not (get $app "enabled")) -}}
{{- fail "proxy.enabled requires shared supervisors and supervisor app_listener.enabled=true" -}}
{{- end -}}
{{- if ne (include "openshell.gatewayClientCaEnabled" .) "true" -}}
{{- fail "proxy.enabled requires gateway TLS and client certificate verification" -}}
{{- end -}}
{{- $domain := include "openshell.proxyDomain" . -}}
{{- if not (regexMatch `^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$` $domain) -}}
{{- fail "proxy.enabled requires a DNS application base_url hostname" -}}
{{- end -}}
{{- $mode := include "openshell.proxyCredentialMode" . -}}
{{- if not (has $mode (list "builtin" "cert-manager" "existing")) -}}
{{- fail "proxy.credentials.mode must be auto, builtin, cert-manager, or existing" -}}
{{- end -}}
{{- $credential := include "openshell.proxyCredentialSecret" . -}}
{{- $grants := include "openshell.proxyGrantsSecret" . -}}
{{- if eq $credential $grants -}}{{- fail "proxy credential and public grants Secrets must be different" -}}{{- end -}}
{{- if has $credential (list .Values.server.tls.certSecretName .Values.server.tls.clientTlsSecretName) -}}
{{- fail "proxy must use a dedicated discovery identity, not the gateway server or shared client TLS Secret" -}}
{{- end -}}
{{- $discovery := .Values.proxy.discovery -}}
{{- if or (eq $discovery.allWorkspaces (not (empty $discovery.workspaces))) (gt (len $discovery.workspaces) 64) (ne (len (uniq $discovery.workspaces)) (len $discovery.workspaces)) -}}
{{- fail "proxy.discovery requires allWorkspaces=true with workspaces=[], or 1–64 distinct workspaces" -}}
{{- end -}}
{{- range $discovery.workspaces -}}
{{- if or (gt (len .) 63) (not (regexMatch `^[a-z0-9]([a-z0-9-]*[a-z0-9])?$` .)) -}}
{{- fail "proxy.discovery.workspaces must contain valid workspace names" -}}
{{- end -}}
{{- end -}}
{{- if and $discovery.gatewayEndpoint (not (hasPrefix "https://" $discovery.gatewayEndpoint)) -}}{{- fail "proxy.discovery.gatewayEndpoint must use HTTPS" -}}{{- end -}}
{{- range $name, $value := dict "listenPort" .Values.proxy.listenPort "readinessPort" .Values.proxy.readinessPort "service.port" .Values.proxy.service.port "gateway.port" .Values.proxy.gateway.port -}}
{{- if or (not (regexMatch `^[0-9]+$` (toString $value))) (lt (int $value) 1) (gt (int $value) 65535) -}}{{- fail (printf "proxy.%s must be a port between 1 and 65535" $name) -}}{{- end -}}
{{- end -}}
{{- if or (lt (int .Values.proxy.listenPort) 1024) (lt (int .Values.proxy.readinessPort) 1024) (eq (int .Values.proxy.listenPort) (int .Values.proxy.readinessPort)) (eq (int .Values.proxy.listenPort) 19901) (eq (int .Values.proxy.readinessPort) 19901) -}}
{{- fail "proxy listen/readiness ports must be distinct unprivileged ports and differ from admin port 19901" -}}
{{- end -}}
{{- range $name, $value := dict "replicas" .Values.proxy.replicas "concurrency" .Values.proxy.concurrency "maxConnections" .Values.proxy.maxConnections "routing.maxRoutes" .Values.proxy.routing.maxRoutes "routing.maxConnectionsPerHost" .Values.proxy.routing.maxConnectionsPerHost "routing.maxLeaseSecs" .Values.proxy.routing.maxLeaseSecs -}}
{{- if or (not (regexMatch `^[0-9]+$` (toString $value))) (lt (int $value) 1) -}}{{- fail (printf "proxy.%s must be a positive integer" $name) -}}{{- end -}}
{{- end -}}
{{- if or (lt (int .Values.proxy.credentials.certificateDurationSecs) 3600) (gt (int .Values.proxy.credentials.certificateDurationSecs) 2592000) (lt (int .Values.proxy.credentials.renewBeforeSecs) 300) (ge (int .Values.proxy.credentials.renewBeforeSecs) (int .Values.proxy.credentials.certificateDurationSecs)) -}}
{{- fail "proxy certificate lifetime must be 1h–30d with renewal at least 5m before expiry" -}}
{{- end -}}
{{- if .Values.proxy.autoscaling.enabled -}}
{{- if or (lt (int .Values.proxy.autoscaling.minReplicas) 1) (lt (int .Values.proxy.autoscaling.maxReplicas) (int .Values.proxy.autoscaling.minReplicas)) (lt (int .Values.proxy.autoscaling.targetCPUUtilizationPercentage) 1) (not .Values.proxy.resources.requests.cpu) -}}
{{- fail "proxy autoscaling requires positive replica/CPU targets, maxReplicas >= minReplicas, and a CPU request" -}}
{{- end -}}
{{- end -}}
{{- if .Values.proxy.gateway.enabled -}}
{{- if and (not .Values.proxy.gateway.create) (not .Values.proxy.gateway.name) -}}{{- fail "proxy.gateway.name is required for an existing Gateway" -}}{{- end -}}
{{- if and .Values.proxy.gateway.create .Values.proxy.gateway.namespace (ne .Values.proxy.gateway.namespace .Release.Namespace) -}}{{- fail "a chart-created application Gateway must use the release namespace" -}}{{- end -}}
{{- if and .Values.proxy.gateway.create .Values.grpcRoute.enabled .Values.grpcRoute.gateway.create (eq (include "openshell.proxyGatewayName" .) (include "openshell.grpcRouteGatewayName" .)) -}}{{- fail "chart-created application and API Gateways must have different names" -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
