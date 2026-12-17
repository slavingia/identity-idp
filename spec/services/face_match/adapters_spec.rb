require 'rails_helper'

RSpec.describe FaceMatch::Adapters do
  let(:reference) { "\xFF\xD8\xFFreference".b }
  let(:probe) { "\xFF\xD8\xFFprobe".b }

  describe FaceMatch::Adapters::Refusing do
    it 'matches nothing and asks the app for nothing' do
      result = described_class.new.compare(reference:, probe:)

      expect(result.passed?(liveness_required: false)).to eq(false)
      expect(result.error).to eq(:not_configured)
      expect(described_class.new.begin_capture(reference:)).to be_nil
    end
  end

  describe FaceMatch::Adapters::SelfHosted do
    let(:status) { 200 }
    let(:answer) do
      {
        match: true,
        score: 0.978367,
        threshold: 0.9,
        model: 'sface',
        model_version: 'sface-0123456789abcdef',
        reference_face_found: true,
        probe_face_found: true,
      }
    end
    let(:sent) { {} }
    let(:connection) do
      request = Struct.new(:headers, :body).new({}, nil)
      response = Struct.new(:status, :body).new(status, answer.to_json)
      double = Object.new
      seen = sent
      double.define_singleton_method(:post) do |path, &block|
        block.call(request)
        seen.merge!(path:, headers: request.headers, body: JSON.parse(request.body))
        response
      end
      double
    end

    subject(:adapter) do
      described_class.new(url: 'http://facematch.internal:8795', key: 'k' * 32, connection:)
    end

    it 'sends both pictures with the shared key and reads the decision' do
      result = adapter.compare(reference:, probe:)

      expect(sent[:path]).to eq('/v1/compare')
      expect(sent[:headers]['Authorization']).to eq("Bearer #{'k' * 32}")
      expect(sent[:body]).to eq(
        'reference' => { 'data' => Base64.strict_encode64(reference) },
        'probe' => { 'data' => Base64.strict_encode64(probe) },
      )
      expect(result.to_h).to include(
        match: true, live: nil, score: 0.978367, threshold: 0.9, vendor: 'self_hosted',
        model: 'sface', version: 'sface-0123456789abcdef', error: nil
      )
    end

    it 'does not judge liveness, so it cannot pass alone while liveness is required' do
      result = adapter.compare(reference:, probe:)

      expect(result.passed?).to eq(false)
      expect(result.passed?(liveness_required: false)).to eq(true)
    end

    context 'when no face is found' do
      let(:answer) { { match: false, score: nil, threshold: 0.9, probe_face_found: false } }

      it 'reports the capture as too poor to compare' do
        expect(adapter.compare(reference:, probe:).failure).to eq(:selfie_quality)
      end
    end

    context 'when the service refuses a picture without saying which' do
      let(:status) { 422 }
      let(:answer) { { error: 'image_dimensions' } }

      it 'does not blame the selfie' do
        expect(adapter.compare(reference:, probe:).failure).to eq(:selfie_unavailable)
      end
    end

    context 'when the service refuses' do
      let(:status) { 503 }
      let(:answer) { { error: 'not_configured' } }

      it 'reports the service code and does not match' do
        result = adapter.compare(reference:, probe:)

        expect(result.error).to eq(:not_configured)
        expect(result.failure(liveness_required: false)).to eq(:selfie_unavailable)
      end
    end

    context 'when the service cannot be reached' do
      let(:connection) do
        double = Object.new
        double.define_singleton_method(:post) { |*| raise IOError, 'connection refused' }
        double
      end

      it 'does not match' do
        expect(adapter.compare(reference:, probe:).error).to eq(:io_error)
      end
    end

    it 'does nothing without an address and a key' do
      adapter = described_class.new(url: '', key: '', connection:)

      expect(adapter.compare(reference:, probe:).error).to eq(:not_configured)
      expect(sent).to be_empty
    end
  end

  describe FaceMatch::Adapters::AwsRekognition do
    let(:session_id) { '0b0d5e3a-3c1f-4a54-9d0e-5f2b7a1c9e10' }
    let(:box) { { width: 0.4, height: 0.5, left: 0.3, top: 0.2 } }
    let(:liveness) do
      {
        session_id:,
        status: 'SUCCEEDED',
        confidence: 97.2,
        reference_image: { bytes: probe, bounding_box: box },
        audit_images: [],
      }
    end
    let(:comparison) do
      {
        source_image_face: { bounding_box: box, confidence: 99.9 },
        face_matches: [{ similarity: 99.6, face: { bounding_box: box, confidence: 99.8 } }],
        unmatched_faces: [],
      }
    end
    let(:client) do
      require 'aws-sdk-rekognition'
      Aws::Rekognition::Client.new(
        region: 'us-east-1',
        stub_responses: {
          create_face_liveness_session: { session_id: },
          get_face_liveness_session_results: liveness,
          compare_faces: comparison,
        },
      )
    end
    let(:sts) do
      Aws::STS::Client.new(
        region: 'us-east-1',
        stub_responses: {
          assume_role: {
            credentials: {
              access_key_id: 'ASIASTUBSTUBSTUBSTUB',
              secret_access_key: 'stub-secret-not-a-key',
              session_token: 'stub-session-token',
              expiration: Time.utc(2030, 1, 1, 0, 15),
            },
          },
        },
      )
    end
    let(:converter) { nil }
    let(:settings) do
      { region: 'us-east-1', client_role_arn: 'arn:aws:iam::000000000000:role/liveness-client' }
    end

    subject(:adapter) do
      described_class.new(
        client:, sts:, converter:, similarity_threshold: 99, liveness_threshold: 90, **settings,
      )
    end

    def sent(to, operation)
      to.api_requests.find { |request| request[:operation_name] == operation }&.dig(:params)
    end

    it 'opens a session and hands the app credentials that can only stream' do
      expect(adapter.begin_capture(reference:)).to eq(
        'kind' => 'aws_face_liveness',
        'session_id' => session_id,
        'region' => 'us-east-1',
        'expires_in' => 180,
        'credentials' => {
          'access_key_id' => 'ASIASTUBSTUBSTUBSTUB',
          'secret_access_key' => 'stub-secret-not-a-key',
          'session_token' => 'stub-session-token',
          'expires_at' => '2030-01-01T00:15:00Z',
        },
      )
      expect(sent(client, :create_face_liveness_session)[:settings]).to eq(audit_images_limit: 0)
      asked = sent(sts, :assume_role)
      expect(asked).to include(
        role_arn: 'arn:aws:iam::000000000000:role/liveness-client', duration_seconds: 900,
      )
      expect(JSON.parse(asked[:policy])['Statement']).to eq(
        [
          'Effect' => 'Allow',
          'Action' => 'rekognition:StartFaceLivenessSession',
          'Resource' => '*',
        ],
      )
    end

    it 'passes a live capture whose face matches the reference' do
      result = adapter.compare(reference:, capture: session_id)

      expect(result.passed?).to eq(true)
      expect(result.to_log).to include(
        live: true, score: 99.6, threshold: 99, liveness_score: 97.2, vendor: 'aws_rekognition',
      )
      expect(sent(client, :get_face_liveness_session_results)).to eq(session_id:)
      expect(sent(client, :compare_faces)).to eq(
        source_image: { bytes: reference },
        target_image: { bytes: probe },
        similarity_threshold: 0,
        quality_filter: 'AUTO',
      )
    end

    context 'when the capture is not confidently live' do
      let(:liveness) { super().merge(confidence: 41.0) }

      it 'does not pass and compares nothing' do
        result = adapter.compare(reference:, capture: session_id)

        expect(result.failure).to eq(:selfie_not_live)
        expect(sent(client, :compare_faces)).to be_nil
      end
    end

    context 'when the faces are not similar enough' do
      let(:comparison) do
        super().merge(
          face_matches: [{ similarity: 71.0, face: { bounding_box: box, confidence: 99.8 } }],
        )
      end

      it 'does not pass' do
        result = adapter.compare(reference:, capture: session_id)

        expect(result.failure).to eq(:selfie_no_match)
        expect(result.score).to eq(71.0)
      end
    end

    context 'when the reference image holds no face, or more than one' do
      let(:comparison) { super().merge(face_matches: []) }

      it 'says the capture could not be used' do
        expect(adapter.compare(reference:, capture: session_id).failure).to eq(:selfie_quality)
      end
    end

    %w[CREATED IN_PROGRESS FAILED EXPIRED].each do |status|
      context "when the session is #{status}" do
        let(:liveness) { { session_id:, status: } }

        it 'does not pass' do
          result = adapter.compare(reference:, capture: session_id)

          expect(result.error).to eq(:liveness_incomplete)
          expect(result.passed?(liveness_required: false)).to eq(false)
        end
      end
    end

    context 'when the service refuses or cannot be reached' do
      let(:liveness) { 'ThrottlingException' }

      it 'is unavailable, not a pass' do
        result = adapter.compare(reference:, capture: session_id)

        expect(result.failure).to eq(:selfie_unavailable)
        expect(result.error).to eq(:throttling_exception)
        expect(adapter.begin_capture).to be_a(Hash)
      end
    end

    it 'does not compare without the session the server made' do
      expect(adapter.compare(reference:, capture: nil).error).to eq(:liveness_session_missing)
    end

    context 'when the chip portrait is JPEG 2000' do
      let(:reference) { "\x00\x00\x00\x0CjP  \r\n\x87\nportrait".b }

      it 'is not compared without a converter' do
        expect(adapter.compare(reference:, capture: session_id).error).to eq(:portrait_format)
        expect(client.api_requests).to be_empty
      end

      context 'with a converter' do
        let(:converter) { ->(_bytes) { "\xFF\xD8\xFFconverted".b } }

        it 'sends the converted portrait' do
          expect(adapter.compare(reference:, capture: session_id).passed?).to eq(true)
          expect(sent(client, :compare_faces)[:source_image]).to eq(
            bytes: "\xFF\xD8\xFFconverted".b,
          )
        end
      end
    end

    context 'when the region, the role or a threshold is not configured' do
      [
        { region: '' },
        { client_role_arn: '' },
        { similarity_threshold: 0 },
        { liveness_threshold: nil },
      ].each do |missing|
        it "refuses without #{missing.keys.first}" do
          adapter = described_class.new(
            client:, sts:,
            **{ similarity_threshold: 99, liveness_threshold: 90 }.merge(settings).merge(missing)
          )

          expect(adapter.begin_capture).to be_nil
          expect(adapter.compare(reference:, capture: session_id).error).to eq(:not_configured)
          expect(client.api_requests).to be_empty
        end
      end
    end

    it 'is refused by the configured default' do
      expect(FaceMatch::ADAPTERS['none']).to eq('FaceMatch::Adapters::Refusing')
      expect(FaceMatch::ADAPTERS['aws_rekognition']).to eq(described_class.name)
    end
  end
end
