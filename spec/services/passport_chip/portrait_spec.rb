require 'rails_helper'

RSpec.describe PassportChip::Portrait do
  let(:record_header) { "\x75\x82\x10\x00\x7F\x61\x82\x0F\xFB\x02\x01\x01FAC\x00010\x00".b }

  it 'finds a JPEG inside data group 2' do
    image = "\xFF\xD8\xFF\xE0jpeg bytes".b
    portrait = described_class.from_data_group(record_header + image)

    expect(portrait.format).to eq('jpeg')
    expect(portrait.image).to eq(image)
  end

  it 'finds a JPEG 2000 file' do
    image = "\x00\x00\x00\x0CjP  \r\n\x87\n".b + 'jp2 bytes'.b
    portrait = described_class.from_data_group(record_header + image)

    expect(portrait.format).to eq('jpeg2000')
    expect(portrait.image).to eq(image)
  end

  it 'finds a bare JPEG 2000 codestream' do
    image = "\xFF\x4F\xFF\x51codestream".b

    expect(described_class.from_data_group(record_header + image).format).to eq('jpeg2000')
  end

  it 'is nothing when there is no image' do
    expect(described_class.from_data_group(record_header)).to be_nil
    expect(described_class.from_data_group(nil)).to be_nil
  end
end
