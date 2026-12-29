# frozen_string_literal: true

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Prints the plan and residency claims of the host Codex login as JSON, for the
# sandbox's placeholder ID token. Prints nothing when the login has no residency
# claim, because only residency-restricted workspaces need them.
#
# Usage: ruby host-claims.rb PATH_TO_CODEX_AUTH_JSON

require "json"

RESIDENCY = %w[chatgpt_data_residency chatgpt_compute_residency].freeze
FORWARDED = ["chatgpt_plan_type", *RESIDENCY].freeze

# The claims are in the access token, a JWT: header.payload.signature, where the
# payload is URL-safe base64 of a JSON object. Nothing is verified here.
def auth_claims(auth_file)
  token = JSON.parse(File.read(auth_file)).dig("tokens", "access_token")
  payload = token.to_s.split(".")[1]
  return {} unless payload

  JSON.parse(payload.tr("-_", "+/").unpack1("m")).fetch("https://api.openai.com/auth", {})
rescue Errno::ENOENT, JSON::ParserError
  {}
end

claims = auth_claims(ARGV.fetch(0)).slice(*FORWARDED)
print JSON.generate(claims) if RESIDENCY.any? { |name| claims.key?(name) }
