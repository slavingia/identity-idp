# frozen_string_literal: true

module PassportChip
  # The machine readable zone held in data group 1, for the passport book
  # format (TD3: two lines of 44 characters, ICAO Doc 9303 part 4).
  class Mrz
    DATA_GROUP_TAG = 0x61
    MRZ_TAG = "\x5F\x1F".b.freeze
    LENGTH = 88
    WEIGHTS = [7, 3, 1].freeze

    attr_reader :text

    def self.from_text(text)
      new(DATA_GROUP_TAG.chr.b + (text.bytesize + 3).chr.b + MRZ_TAG + text.bytesize.chr.b + text.b)
    end

    def initialize(data_group)
      bytes = data_group.b
      start = bytes.index(MRZ_TAG)
      raise Error.new(:mrz) if bytes.getbyte(0) != DATA_GROUP_TAG || start.nil?

      length = bytes.getbyte(start + 2)
      @text = bytes.byteslice(start + 3, length).to_s.force_encoding('ASCII')
      raise Error.new(:mrz) if @text.length != LENGTH || !@text.match?(/\A[A-Z0-9<]+\z/)
      verify_check_digits
    end

    def self.check_digit(value)
      value.each_char.with_index.sum do |char, index|
        number = if char == '<'
                   0
                 elsif char.match?(/\d/)
                   char.to_i
                 else
                   char.ord - 55
                 end
        number * WEIGHTS[index % 3]
      end % 10
    end

    def document_code = clean(line1[0, 2])

    def issuing_country_code = clean(line1[2, 3])

    def last_name = names.first

    def first_name = names[1]

    def middle_name = names[2..].to_a.join(' ').presence

    def document_number = clean(line2[0, 9])

    def nationality_code = clean(line2[10, 3])

    def sex = { 'M' => 'male', 'F' => 'female' }[line2[20]]

    def birth_date(today: Time.zone.today)
      date = parse_date(line2[13, 6], century: today.year / 100 * 100)
      date > today ? date.prev_year(100) : date
    end

    def expiration_date
      parse_date(line2[21, 6], century: 2000)
    end

    def book?
      document_code.start_with?('P')
    end

    private

    def line1 = text[0, 44]

    def line2 = text[44, 44]

    def names
      @names ||= begin
        surname, given = line1[5, 39].split('<<', 2)
        [clean(surname), *given.to_s.split('<').compact_blank]
      end
    end

    def clean(value)
      value.to_s.tr('<', ' ').strip
    end

    def parse_date(value, century:)
      Date.new(century + value[0, 2].to_i, value[2, 2].to_i, value[4, 2].to_i)
    rescue Date::Error
      raise Error.new(:mrz)
    end

    def verify_check_digits
      checks = [
        [line2[0, 9], line2[9]],
        [line2[13, 6], line2[19]],
        [line2[21, 6], line2[27]],
        [line2[0, 10] + line2[13, 7] + line2[21, 22], line2[43]],
      ]
      return if checks.all? { |value, digit| self.class.check_digit(value).to_s == digit }
      raise Error.new(:mrz)
    end
  end
end
