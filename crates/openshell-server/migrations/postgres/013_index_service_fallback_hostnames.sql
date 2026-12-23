-- SPDX-License-Identifier: Apache-2.0

CREATE INDEX IF NOT EXISTS objects_service_fallback_hostname_idx
    ON objects ((labels ->> 'service-fallback-hostname'))
    WHERE object_type = 'service_endpoint'
      AND labels ->> 'service-fallback-hostname' IS NOT NULL;
