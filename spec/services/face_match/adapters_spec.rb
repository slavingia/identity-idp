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
    let(:liveness_confidence) { 97.2 }
    let(:similarity) { 99.6 }
    let(:client) do
      liveness = Struct.new(:status, :confidence, :reference_image).new(
        'SUCCEEDED', liveness_confidence, Struct.new(:bytes).new(probe)
      )
      matches = similarity ? [Struct.new(:similarity).new(similarity)] : []
      comparison = Struct.new(:face_matches).new(matches)
      session = Struct.new(:session_id).new('session-1')
      double = Object.new
      double.define_singleton_method(:create_face_liveness_session) { session }
      double.define_singleton_method(:get_face_liveness_session_results) { |**| liveness }
      double.define_singleton_method(:compare_faces) { |**| comparison }
      double
    end

    subject(:adapter) do
      described_class.new(client:, similarity_threshold: 99, liveness_threshold: 90)
    end

    it 'asks the app to run the liveness capture for a session' do
      expect(adapter.begin_capture(reference:)).to eq(
        'kind' => 'aws_face_liveness', 'session_id' => 'session-1',
      )
    end

    it 'passes a live capture whose face matches the reference' do
      result = adapter.compare(reference:, probe: nil, capture: 'session-1')

      expect(result.passed?).to eq(true)
      expect(result.to_h).to include(live: true, score: 99.6, threshold: 99)
    end

    context 'when the capture is not confidently live' do
      let(:liveness_confidence) { 41.0 }

      it 'does not pass' do
        result = adapter.compare(reference:, probe: nil, capture: 'session-1')

        expect(result.failure).to eq(:selfie_not_live)
      end
    end

    context 'when the faces are not similar enough' do
      let(:similarity) { 71.0 }

      it 'does not pass' do
        result = adapter.compare(reference:, probe: nil, capture: 'session-1')

        expect(result.failure).to eq(:selfie_no_match)
      end
    end
  end
end
