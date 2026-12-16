# frozen_string_literal: true

module FaceMatch
  module Adapters
    # A sketch of the comparison with Amazon Rekognition: Face Liveness for
    # the capture, then CompareFaces between the chip portrait and the
    # reference image the liveness session kept. It has never been called.
    # The application does not bundle the aws-sdk-rekognition gem, so a client
    # that answers like Aws::Rekognition::Client has to be given.
    class AwsRekognition
      VENDOR = 'aws_rekognition'
      SUCCEEDED = 'SUCCEEDED'

      def initialize(
        client:,
        similarity_threshold: IdentityConfig.store.face_match_similarity_threshold,
        liveness_threshold: IdentityConfig.store.face_match_liveness_threshold
      )
        @client = client
        @similarity_threshold = similarity_threshold
        @liveness_threshold = liveness_threshold
      end

      # The app runs the vendor's liveness capture for this session.
      def begin_capture(reference: nil) # rubocop:disable Lint/UnusedMethodArgument
        session = client.create_face_liveness_session
        { 'kind' => 'aws_face_liveness', 'session_id' => session.session_id }
      end

      def compare(reference:, probe:, capture: nil) # rubocop:disable Lint/UnusedMethodArgument
        liveness = client.get_face_liveness_session_results(session_id: capture.to_s)
        if liveness.status != SUCCEEDED
          return Result.new(match: false, vendor: VENDOR, error: :liveness_incomplete)
        end

        live = liveness.confidence.to_f >= liveness_threshold
        comparison = client.compare_faces(
          source_image: { bytes: reference },
          target_image: { bytes: liveness.reference_image.bytes },
          similarity_threshold: 0,
        )
        score = comparison.face_matches.map(&:similarity).max
        Result.new(
          match: score.present? && score >= similarity_threshold,
          live:,
          score:,
          threshold: similarity_threshold,
          vendor: VENDOR,
        )
      rescue StandardError => err
        Result.new(match: false, vendor: VENDOR, error: err.class.name.demodulize.underscore.to_sym)
      end

      private

      attr_reader :client, :similarity_threshold, :liveness_threshold
    end
  end
end
