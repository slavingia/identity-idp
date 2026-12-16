# frozen_string_literal: true

module PassportChip
  # The holder's photo from data group 2 (ICAO Doc 9303 part 10). The data
  # group wraps a biometric record around the image, so the image is found by
  # where a JPEG or JPEG 2000 begins.
  class Portrait
    STARTS = {
      "\xFF\xD8\xFF".b => 'jpeg',
      "\x00\x00\x00\x0CjP  \r\n\x87\n".b => 'jpeg2000',
      "\xFF\x4F\xFF\x51".b => 'jpeg2000',
    }.freeze

    attr_reader :image, :format

    # @return [Portrait, nil]
    def self.from_data_group(data_group)
      bytes = data_group.to_s.b
      start, format = STARTS.filter_map do |marker, name|
        index = bytes.index(marker)
        [index, name] if index
      end.min_by(&:first)
      new(image: bytes[start..], format:) if start
    end

    def initialize(image:, format:)
      @image = image
      @format = format
    end
  end
end
