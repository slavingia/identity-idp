# frozen_string_literal: true

module AppAttestation
  AttestedKey = Struct.new(:platform, :key_id, :public_key, :app_id, keyword_init: true)
end
