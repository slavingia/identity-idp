# frozen_string_literal: true

class AppAttestationKey < ApplicationRecord
  PLATFORMS = %w[ios android].freeze

  validates :platform, inclusion: { in: PLATFORMS }
  validates :key_id, :public_key, :app_id, presence: true

  def public_key_der
    Base64.strict_decode64(public_key)
  end
end
