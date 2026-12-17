# frozen_string_literal: true

module PassportChip
  # The vendor liveness session the server opened for a capture session. It is
  # kept on the server so the result that is fetched is the one for the session
  # the server made, whatever the app sends back, and it is used once.
  class LivenessSession
    def self.keep(uuid, session_id, expires_in:)
      REDIS_POOL.with { |client| client.set(key(uuid), session_id.to_s, ex: expires_in.to_i) }
    end

    # @return [String, nil]
    def self.take(uuid)
      REDIS_POOL.with { |client| client.getdel(key(uuid)) }.presence
    end

    def self.key(uuid)
      "dcs:chip-liveness:#{uuid}"
    end
  end
end
