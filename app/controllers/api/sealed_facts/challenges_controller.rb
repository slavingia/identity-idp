# frozen_string_literal: true

module Api
  module SealedFacts
    # Issues the challenge an agency's app attests against before it asks for
    # seals to be signed. See SealedFacts::Challenge.
    class ChallengesController < ApplicationController
      include SealedFactsApiConcern

      def create
        render json: {
          challenge: ::SealedFacts::Challenge.issue(access_token:),
          expires_in: AppAttestation::RequestVerifier::CHALLENGE_TTL.to_i,
        }
      end
    end
  end
end
