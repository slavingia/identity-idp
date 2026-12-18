# frozen_string_literal: true

module Api
  module SealedFacts
    # The public keys seals are signed with. Anyone may read them. A checker
    # fetches them before it asks anyone anything, so the request says nothing
    # about a person, and checking an answer afterwards contacts nobody.
    class KeysController < ApplicationController
      include RenderConditionConcern

      prepend_before_action :skip_session_load
      prepend_before_action :skip_session_expiration
      skip_before_action :disable_caching

      check_or_render_not_found -> { ::SealedFacts::SigningKey.configured? }

      def index
        expires_in 1.hour, public: true

        render json: {
          issuer: ::SealedFacts::SigningKey.issuer,
          keys: [::SealedFacts::SigningKey.signer.jwk],
        }
      end
    end
  end
end
