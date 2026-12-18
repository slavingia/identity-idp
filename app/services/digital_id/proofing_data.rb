# frozen_string_literal: true

module DigitalId
  # Turns the elements of a verified wallet ID into the attributes the steps
  # after document capture read. An ID made from a passport becomes passport
  # attributes without a machine readable zone; a mobile driver's license
  # becomes state ID attributes. Which element holds each attribute is
  # configuration, by document type.
  class ProofingData
    REQUIRED = %w[family_name given_name].freeze

    # @param [DigitalId::MdocVerifier::Result] result A successful result
    def initialize(result, today: Time.zone.today)
      @doc_type = result.doc_type
      names = Config.element_names(doc_type)
      @values = names.transform_values { |name| result.elements[name] }
      @today = today
    end

    # @return [Symbol, nil] Why the elements cannot be used
    def error
      return :elements_missing if REQUIRED.any? { |name| text(name).blank? }
      return :elements_missing if date('birth_date').nil?
      expiry = date('expiry_date')
      return :document_expired if expiry && expiry < today
      nil
    end

    def passport_derived?
      Config::PASSPORT_DERIVED.include?(doc_type)
    end

    # @return [Pii::Passport, Pii::StateId]
    def pii
      passport_derived? ? passport : state_id
    end

    private

    attr_reader :doc_type, :values, :today

    def passport
      Pii::Passport.new(
        first_name: text('given_name'),
        last_name: text('family_name'),
        middle_name: nil,
        name_suffix: nil,
        dob: date('birth_date')&.iso8601,
        sex: nil,
        birth_place: nil,
        passport_expiration: date('expiry_date')&.iso8601,
        issuing_country_code: text('issuing_country'),
        mrz: nil,
        passport_issued: date('issue_date')&.iso8601,
        nationality_code: text('nationality'),
        document_number: text('document_number'),
        document_type_received: Idp::Constants::DocumentTypes::PASSPORT,
      )
    end

    def state_id
      Pii::StateId.new(
        first_name: text('given_name'),
        last_name: text('family_name'),
        middle_name: nil,
        name_suffix: nil,
        address1: text('address'),
        address2: nil,
        city: text('city'),
        state: text('state'),
        zipcode: text('postal_code'),
        dob: date('birth_date')&.iso8601,
        sex: nil,
        height: nil,
        weight: nil,
        eye_color: nil,
        state_id_expiration: date('expiry_date')&.iso8601,
        state_id_issued: date('issue_date')&.iso8601,
        state_id_jurisdiction: text('jurisdiction').to_s.delete_prefix('US-').presence,
        state_id_number: text('document_number'),
        document_type_received: Idp::Constants::DocumentTypes::MDL,
        issuing_country_code: text('issuing_country'),
      )
    end

    def text(name)
      value = values[name]
      value.is_a?(String) ? value.strip.presence : nil
    end

    def date(name)
      value = values[name]
      value = value[name] if value.is_a?(Hash)
      value.is_a?(String) ? Date.iso8601(value[0, 10]) : nil
    rescue Date::Error
      nil
    end
  end
end
