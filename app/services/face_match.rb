# frozen_string_literal: true

# Compares a reference portrait, such as the one a passport chip carries under
# the issuing country's signature, with a live capture of a person's face. The
# comparison itself belongs to whichever service is configured; the default
# refuses. Every adapter answers `capture_kind`, the name of the vendor capture
# the app must run or nil, `begin_capture`, which returns what the app
# needs to run a vendor's own capture or nil when a still image is enough, and
# `compare(reference:, probe:, capture:)`, which returns a FaceMatch::Result.
module FaceMatch
  ADAPTERS = {
    'none' => 'FaceMatch::Adapters::Refusing',
    'self_hosted' => 'FaceMatch::Adapters::SelfHosted',
    'aws_rekognition' => 'FaceMatch::Adapters::AwsRekognition',
  }.freeze

  # The Azure adapter is a sketch that needs a client to be built for it, so
  # it is not selectable from configuration.
  def self.adapter
    name = ADAPTERS.fetch(IdentityConfig.store.face_match_adapter.to_s, ADAPTERS['none'])
    name.constantize.new
  end

  def self.liveness_required?
    IdentityConfig.store.face_match_liveness_required
  end
end
