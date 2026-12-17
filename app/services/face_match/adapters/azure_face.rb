# frozen_string_literal: true

module FaceMatch
  module Adapters
    # A sketch of the comparison with Azure AI Face "liveness with verify":
    # the server opens a session with the chip portrait as the image to verify
    # against, the app runs the vendor's capture with the session's token, and
    # the server reads back the liveness decision and the verification. It has
    # never been called, and the paths and field names follow the vendor's
    # public description without having been tried.
    class AzureFace
      VENDOR = 'azure_face'
      SESSIONS_PATH = 'face/v1.2/detectLivenessWithVerify-sessions'

      def initialize(connection:)
        @connection = connection
      end

      def capture_kind
        'azure_face_liveness'
      end

      def begin_capture(reference: nil)
        response = connection.post(SESSIONS_PATH) do |request|
          request.body = {
            'livenessOperationMode' => 'PassiveActive',
            'verifyImage' => Faraday::Multipart::FilePart.new(
              StringIO.new(reference), 'application/octet-stream'
            ),
          }
        end
        body = JSON.parse(response.body)
        {
          'kind' => 'azure_face_liveness',
          'session_id' => body['sessionId'],
          'token' => body['authToken'],
        }
      end

      def compare(reference:, probe:, capture: nil) # rubocop:disable Lint/UnusedMethodArgument
        body = JSON.parse(connection.get("#{SESSIONS_PATH}/#{capture}").body)
        attempt = Array(body.dig('results', 'attempts')).last.to_h['result'].to_h
        verification = attempt['verifyResult'].to_h
        Result.new(
          match: verification['isIdentical'] == true,
          live: attempt['livenessDecision'] == 'realface',
          score: verification['matchConfidence'],
          vendor: VENDOR,
          model: body['modelVersion'],
        )
      rescue StandardError => err
        Result.new(match: false, vendor: VENDOR, error: err.class.name.demodulize.underscore.to_sym)
      end

      private

      attr_reader :connection
    end
  end
end
