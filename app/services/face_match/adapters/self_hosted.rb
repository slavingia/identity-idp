# frozen_string_literal: true

module FaceMatch
  module Adapters
    # A comparison service the agency runs on its own machines, reached at an
    # internal address with a shared key. It takes the two pictures and gives
    # a decision against a threshold its operator set. It does not judge
    # whether the capture is of a live person, so `live` is always nil.
    class SelfHosted
      VENDOR = 'self_hosted'
      PATH = '/v1/compare'

      def initialize(
        url: IdentityConfig.store.face_match_self_hosted_url,
        key: IdentityConfig.store.face_match_self_hosted_key,
        timeout: IdentityConfig.store.face_match_timeout_seconds,
        connection: nil
      )
        @url = url
        @key = key
        @timeout = timeout
        @connection = connection
      end

      def capture_kind
        nil
      end

      def begin_capture(reference: nil) # rubocop:disable Lint/UnusedMethodArgument
        nil
      end

      def compare(reference:, probe:, capture: nil) # rubocop:disable Lint/UnusedMethodArgument
        return failure(:not_configured) if url.blank? || key.blank?

        response = connection.post(PATH) do |request|
          request.headers['Authorization'] = "Bearer #{key}"
          request.headers['Content-Type'] = 'application/json'
          request.body = {
            reference: { data: Base64.strict_encode64(reference) },
            probe: { data: Base64.strict_encode64(probe) },
          }.to_json
        end
        body = JSON.parse(response.body.to_s)
        if response.status != 200
          return failure(body['error'].presence || "http_#{response.status}")
        end

        Result.new(
          match: body['match'] == true,
          live: nil,
          score: body['score'],
          threshold: body['threshold'],
          vendor: VENDOR,
          model: body['model'],
          version: body['model_version'],
          usable: body['probe_face_found'] != false,
        )
      rescue JSON::ParserError
        failure(:malformed_answer)
      rescue StandardError => err
        failure(err.class.name.demodulize.underscore)
      end

      private

      attr_reader :url, :key, :timeout

      def connection
        @connection ||= Faraday.new(url:, request: { open_timeout: timeout, timeout: })
      end

      def failure(error)
        Result.new(match: false, vendor: VENDOR, error: error.to_sym)
      end
    end
  end
end
