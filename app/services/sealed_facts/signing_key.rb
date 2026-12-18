# frozen_string_literal: true

module SealedFacts
  # The key seals are signed with, and the signer that holds it. The key is
  # kept for seals alone, so a seal can never be taken for an ID token.
  module SigningKey
    # Off unless it is switched on and has a key to sign with.
    def self.configured?
      IdentityConfig.store.sealed_facts_enabled &&
        IdentityConfig.store.sealed_facts_signing_key.present?
    end

    def self.signer
      Signer.new(
        private_key:,
        issuer:,
        lifetime_days: IdentityConfig.store.sealed_facts_lifetime_days,
        max_seals: IdentityConfig.store.sealed_facts_max_seals_per_request,
      )
    end

    # The issuer OpenID Connect uses, so one name stands for Login.gov in both.
    def self.issuer
      Rails.application.routes.url_helpers.root_url
    end

    def self.private_key
      pem = IdentityConfig.store.sealed_facts_signing_key
      @private_keys ||= {}
      @private_keys[pem] ||= OpenSSL::PKey::EC.new(pem)
    end
  end
end
