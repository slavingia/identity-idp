require 'rails_helper'

RSpec.describe DigitalId::ProofingData do
  subject(:data) { described_class.new(result, today: Date.new(2026, 12, 15)) }

  let(:doc_type) { 'org.iso.23220.photoid.1' }
  let(:elements) do
    {
      'org.iso.23220.1/family_name_unicode' => 'Eriksson',
      'org.iso.23220.1/given_name_unicode' => 'Anna Maria',
      'org.iso.23220.1/birth_date' => { 'birth_date' => '1974-08-12' },
      'org.iso.23220.1/document_number' => 'L898902C3',
      'org.iso.23220.1/issuing_country' => 'US',
      'org.iso.23220.1/expiry_date' => '2031-04-15',
    }
  end
  let(:result) do
    DigitalId::MdocVerifier::Result.new(success: true, doc_type:, elements:)
  end
  let(:names) do
    {
      'org.iso.23220.photoid.1' => {
        'family_name' => 'org.iso.23220.1/family_name_unicode',
        'given_name' => 'org.iso.23220.1/given_name_unicode',
        'birth_date' => 'org.iso.23220.1/birth_date',
        'document_number' => 'org.iso.23220.1/document_number',
        'issuing_country' => 'org.iso.23220.1/issuing_country',
        'expiry_date' => 'org.iso.23220.1/expiry_date',
      },
      'org.iso.18013.5.1.mDL' => {
        'family_name' => 'org.iso.18013.5.1/family_name',
        'given_name' => 'org.iso.18013.5.1/given_name',
        'birth_date' => 'org.iso.18013.5.1/birth_date',
        'document_number' => 'org.iso.18013.5.1/document_number',
        'jurisdiction' => 'org.iso.18013.5.1/issuing_jurisdiction',
        'state' => 'org.iso.18013.5.1/resident_state',
        'expiry_date' => 'org.iso.18013.5.1/expiry_date',
      },
    }
  end

  before do
    allow(IdentityConfig.store).to receive(:digital_id_elements).and_return(names)
  end

  it 'makes passport attributes without a machine readable zone from an ID made from a passport' do
    expect(data.error).to be_nil
    expect(data.pii.to_h).to include(
      first_name: 'Anna Maria',
      last_name: 'Eriksson',
      dob: '1974-08-12',
      document_number: 'L898902C3',
      issuing_country_code: 'US',
      passport_expiration: '2031-04-15',
      mrz: nil,
      document_type_received: 'passport',
    )
  end

  context 'with a mobile driver\'s license' do
    let(:doc_type) { 'org.iso.18013.5.1.mDL' }
    let(:elements) do
      {
        'org.iso.18013.5.1/family_name' => 'Eriksson',
        'org.iso.18013.5.1/given_name' => 'Anna',
        'org.iso.18013.5.1/birth_date' => '1974-08-12',
        'org.iso.18013.5.1/document_number' => 'D1234567',
        'org.iso.18013.5.1/issuing_jurisdiction' => 'US-UT',
        'org.iso.18013.5.1/resident_state' => 'UT',
        'org.iso.18013.5.1/expiry_date' => '2030-01-01T00:00:00Z',
      }
    end

    it 'makes state ID attributes' do
      expect(data.error).to be_nil
      expect(data.pii.to_h).to include(
        last_name: 'Eriksson',
        state: 'UT',
        state_id_jurisdiction: 'UT',
        state_id_number: 'D1234567',
        state_id_expiration: '2030-01-01',
        document_type_received: 'mobile_drivers_license',
      )
    end
  end

  context 'without a date of birth' do
    let(:elements) { super().except('org.iso.23220.1/birth_date') }

    it 'cannot be used' do
      expect(data.error).to eq(:elements_missing)
    end
  end

  context 'when the document it was made from has expired' do
    let(:elements) { super().merge('org.iso.23220.1/expiry_date' => '2026-12-01') }

    it 'cannot be used' do
      expect(data.error).to eq(:document_expired)
    end
  end

  context 'with a document type that has no element names configured' do
    let(:doc_type) { 'com.example.unknown' }

    it 'cannot be used' do
      expect(data.error).to eq(:elements_missing)
    end
  end
end
