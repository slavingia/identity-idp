# frozen_string_literal: true

# rubocop:disable Style/MutableConstant
module PassportChip
  # The chip's photo, kept encrypted and only for as long as a selfie may
  # still be compared with it for the same document capture session.
  StoredPortrait = RedactedStruct.new(:id, :image, :format, keyword_init: true) do
    def self.redis_key_prefix
      'dcs:chip-portrait'
    end

    def self.keep(uuid, portrait)
      EncryptedRedisStructStorage.store(
        new(id: uuid, image: Base64.strict_encode64(portrait.image), format: portrait.format),
        expires_in: valid_for.in_seconds,
      )
    end

    # @return [String, nil] The image bytes
    def self.image_for(uuid)
      stored = EncryptedRedisStructStorage.load(uuid, type: self)
      stored&.image.presence && Base64.strict_decode64(stored.image)
    end

    def self.discard(uuid)
      REDIS_POOL.with do |client|
        client.del(EncryptedRedisStructStorage.key(uuid, type: self))
      end
    end

    def self.valid_for
      IdentityConfig.store.passport_chip_portrait_valid_for_minutes.minutes
    end
  end
end
# rubocop:enable Style/MutableConstant
