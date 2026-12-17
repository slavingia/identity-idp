# frozen_string_literal: true

module FaceMatch
  module Adapters
    # Amazon Rekognition: Face Liveness for the capture, then CompareFaces
    # between the chip portrait and the reference image the liveness session
    # kept. The server creates the session, reads its result and compares; the
    # app is handed credentials that can only start the liveness stream. Chosen
    # only by `face_match_adapter: aws_rekognition`, and it refuses unless the
    # region, the app's role and both thresholds are configured. It has been
    # exercised against the SDK's stubbed responses and has never called AWS.
    class AwsRekognition
      VENDOR = 'aws_rekognition'
      KIND = 'aws_face_liveness'
      SUCCEEDED = 'SUCCEEDED'
      SESSION_SECONDS = 180
      CREDENTIAL_SECONDS = 900
      MAX_IMAGE_BYTES = 5 * 1024 * 1024
      STREAM_ONLY = {
        Version: '2012-10-17',
        Statement: [
          { Effect: 'Allow', Action: 'rekognition:StartFaceLivenessSession', Resource: '*' },
        ],
      }.to_json.freeze
      DIRECT_FORMATS = {
        "\xFF\xD8\xFF".b => 'jpeg',
        "\x89PNG\r\n\x1A\n".b => 'png',
      }.freeze

      # @param converter [#call, nil] Turns a JPEG 2000 portrait into JPEG
      #   bytes. Rekognition takes JPEG and PNG only, and no decoder is chosen
      #   here: without one a JPEG 2000 portrait is not compared.
      def initialize(
        client: nil,
        sts: nil,
        converter: nil,
        region: IdentityConfig.store.face_match_aws_region,
        client_role_arn: IdentityConfig.store.face_match_aws_client_role_arn,
        similarity_threshold: IdentityConfig.store.face_match_similarity_threshold,
        liveness_threshold: IdentityConfig.store.face_match_liveness_threshold
      )
        @client = client
        @sts = sts
        @converter = converter
        @region = region.to_s
        @client_role_arn = client_role_arn.to_s
        @similarity_threshold = similarity_threshold
        @liveness_threshold = liveness_threshold
      end

      def capture_kind
        KIND
      end

      # The app runs the vendor's liveness capture for this session.
      # @return [Hash, nil] nil when the session could not be made
      def begin_capture(reference: nil) # rubocop:disable Lint/UnusedMethodArgument
        return nil if !configured?

        session = client.create_face_liveness_session(
          client_request_token: SecureRandom.hex(16),
          settings: { audit_images_limit: 0 },
        )
        granted = sts.assume_role(
          role_arn: client_role_arn,
          role_session_name: "liveness-#{SecureRandom.hex(8)}",
          duration_seconds: CREDENTIAL_SECONDS,
          policy: STREAM_ONLY,
        ).credentials
        {
          'kind' => KIND,
          'session_id' => session.session_id,
          'region' => region,
          'expires_in' => SESSION_SECONDS,
          'credentials' => {
            'access_key_id' => granted.access_key_id,
            'secret_access_key' => granted.secret_access_key,
            'session_token' => granted.session_token,
            'expires_at' => granted.expiration.utc.iso8601,
          },
        }
      rescue StandardError
        nil
      end

      # @param capture [String] The session the server made in begin_capture
      def compare(reference:, probe: nil, capture: nil) # rubocop:disable Lint/UnusedMethodArgument
        return failed(:not_configured) if !configured?
        return failed(:liveness_session_missing) if capture.blank?
        source = comparable(reference)
        return failed(:portrait_format) if source.blank? || source.bytesize > MAX_IMAGE_BYTES

        liveness = client.get_face_liveness_session_results(session_id: capture.to_s)
        if liveness.status != SUCCEEDED || liveness.confidence.nil?
          return failed(:liveness_incomplete)
        end

        confidence = liveness.confidence.to_f
        if confidence < liveness_threshold
          return Result.new(match: false, live: false, vendor: VENDOR, liveness_score: confidence)
        end
        selfie = liveness.reference_image&.bytes
        return failed(:liveness_incomplete) if selfie.blank?

        judge(source:, selfie:, confidence:)
      rescue StandardError => err
        failed(err.class.name.demodulize.underscore.to_sym)
      end

      private

      attr_reader :converter, :region, :client_role_arn, :similarity_threshold, :liveness_threshold

      def judge(source:, selfie:, confidence:)
        comparison = client.compare_faces(
          source_image: { bytes: source },
          target_image: { bytes: selfie },
          similarity_threshold: 0,
          quality_filter: 'AUTO',
        )
        scores = comparison.face_matches.map(&:similarity)
        if scores.size + comparison.unmatched_faces.size != 1
          return Result.new(match: false, live: true, usable: false, vendor: VENDOR)
        end

        score = scores.max.to_f
        Result.new(
          match: score >= similarity_threshold,
          live: true,
          score:,
          threshold: similarity_threshold,
          liveness_score: confidence,
          vendor: VENDOR,
        )
      end

      def configured?
        region.present? && client_role_arn.present? &&
          similarity_threshold.to_f.positive? && liveness_threshold.to_f.positive?
      end

      def comparable(reference)
        bytes = reference.to_s.b
        return bytes if DIRECT_FORMATS.keys.any? { |start| bytes.start_with?(start) }
        converter&.call(bytes)
      end

      def failed(error)
        Result.new(match: false, vendor: VENDOR, error:)
      end

      def client
        @client ||= begin
          require 'aws-sdk-rekognition'
          Aws::Rekognition::Client.new(
            region:,
            http_open_timeout: IdentityConfig.store.face_match_timeout_seconds,
            http_read_timeout: IdentityConfig.store.face_match_timeout_seconds,
            retry_limit: 1,
          )
        end
      end

      def sts
        @sts ||= Aws::STS::Client.new(
          region:,
          http_open_timeout: IdentityConfig.store.face_match_timeout_seconds,
          http_read_timeout: IdentityConfig.store.face_match_timeout_seconds,
        )
      end
    end
  end
end
