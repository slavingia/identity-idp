# frozen_string_literal: true

module PassportChip
  # Decides whether a presented digital ID and a passport's machine readable
  # zone describe the same person. The machine readable zone holds names in
  # capital letters without accents and cuts long names short, so names are
  # compared in that form and a cut-off name matches by its beginning. Elements
  # the presentation does not carry are not required; elements it does carry
  # must agree.
  class DigitalIdMatch
    REQUIRED = %i[family_name given_name birth_date].freeze
    NAME_FIELD_LENGTH = 39

    FIELDS = (REQUIRED + %i[document_number issuing_country]).freeze

    # @param [Hash] elements The presentation's elements
    # @param [PassportChip::Mrz] mrz
    # @param [Hash, nil] names For each of FIELDS, the key that holds it in
    #   elements, such as "org.iso.18013.5.1/family_name". Without it the
    #   elements are taken to be keyed by the field names themselves.
    def initialize(elements:, mrz:, names: nil)
      elements = elements.to_h.stringify_keys
      names = names.presence&.stringify_keys || FIELDS.index_with(&:to_s).stringify_keys
      @elements = FIELDS.index_with { |field| elements[names[field.to_s].to_s] }
      @mrz = mrz
    end

    def match?
      REQUIRED.all? { |name| elements[name].present? } &&
        name_matches?(elements[:family_name], mrz.last_name) &&
        name_matches?(elements[:given_name], [mrz.first_name, mrz.middle_name].compact.join(' ')) &&
        date(elements[:birth_date]) == mrz.birth_date &&
        optional_matches?(:document_number, mrz.document_number) &&
        optional_matches?(:issuing_country, mrz.issuing_country_code)
    end

    private

    attr_reader :elements, :mrz

    def name_matches?(presented, from_mrz)
      presented = normalize(presented)
      from_mrz = normalize(from_mrz)
      return false if presented.blank? || from_mrz.blank?
      return true if presented == from_mrz
      names_truncated? && presented.start_with?(from_mrz)
    end

    def names_truncated?
      !mrz.text[5, NAME_FIELD_LENGTH].end_with?('<')
    end

    def optional_matches?(name, from_mrz)
      elements[name].blank? || normalize(elements[name]) == normalize(from_mrz)
    end

    def normalize(value)
      I18n.transliterate(value.to_s).upcase.gsub(/[^A-Z0-9]+/, ' ').strip
    end

    def date(value)
      value.is_a?(Date) ? value : Date.iso8601(value.to_s)
    rescue Date::Error
      nil
    end
  end
end
