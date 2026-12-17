require 'rails_helper'

RSpec.describe PassportChip::DigitalIdMatch do
  include PassportChipHelper

  subject(:match?) { described_class.new(elements:, mrz:, names:).match? }

  let(:names) { nil }

  let(:mrz) { PassportChip::Mrz.new(passport_data_group_1) }
  let(:elements) do
    { 'family_name' => 'Eriksson', 'given_name' => 'Anna Maria', 'birth_date' => '1974-08-12' }
  end

  it { is_expected.to eq(true) }

  context 'with accents and punctuation the machine readable zone cannot hold' do
    let(:elements) { super().merge('family_name' => 'Érikssón', 'given_name' => 'Anna-Maria') }

    it { is_expected.to eq(true) }
  end

  context 'with another family name' do
    let(:elements) { super().merge('family_name' => 'Larsson') }

    it { is_expected.to eq(false) }
  end

  context 'with another date of birth' do
    let(:elements) { super().merge('birth_date' => '1974-08-13') }

    it { is_expected.to eq(false) }
  end

  context 'without a date of birth' do
    let(:elements) { super().except('birth_date') }

    it { is_expected.to eq(false) }
  end

  context 'with a document number that agrees' do
    let(:elements) { super().merge('document_number' => 'L898902C3') }

    it { is_expected.to eq(true) }
  end

  context 'with a document number that does not agree' do
    let(:elements) { super().merge('document_number' => 'X00000000') }

    it { is_expected.to eq(false) }
  end

  context 'with a longer given name than the machine readable zone, which was not cut short' do
    let(:elements) { super().merge('given_name' => 'Anna Maria Lovisa') }

    it { is_expected.to eq(false) }
  end

  context 'with the element names of a document type' do
    let(:names) do
      {
        'family_name' => 'org.iso.23220.1/family_name_unicode',
        'given_name' => 'org.iso.23220.1/given_name_unicode',
        'birth_date' => 'org.iso.23220.1/birth_date',
        'document_number' => 'org.iso.23220.1/document_number',
      }
    end
    let(:elements) do
      {
        'org.iso.23220.1/family_name_unicode' => 'Eriksson',
        'org.iso.23220.1/given_name_unicode' => 'Anna Maria',
        'org.iso.23220.1/birth_date' => '1974-08-12',
      }
    end

    it { is_expected.to eq(true) }

    context 'when an optional element is present and disagrees' do
      let(:elements) { super().merge('org.iso.23220.1/document_number' => 'X00000000') }

      it { is_expected.to eq(false) }
    end

    context 'when the elements are under other names' do
      let(:elements) do
        { 'family_name' => 'Eriksson', 'given_name' => 'Anna Maria', 'birth_date' => '1974-08-12' }
      end

      it { is_expected.to eq(false) }
    end
  end
end
