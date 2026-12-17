# frozen_string_literal: true

namespace :passport_chip do
  desc 'Rebuild the trusted country signing certificates from the configured master lists'
  task refresh_master_lists: :environment do
    lists = IdentityConfig.store.passport_chip_master_list_paths.flat_map do |path|
      contents = File.binread(path)
      path.end_with?('.ldif') ? PassportChip::MasterList.from_ldif(contents) : [contents]
    end
    store = PassportChip::MasterListStore.new(
      lists:,
      signer_roots: IdentityConfig.store.passport_chip_master_list_signer_certificates,
    )
    summary = store.summary
    puts "Master lists used: #{summary.lists_used}, refused: #{summary.lists_refused.size}"
    summary.lists_refused.each { |index, reason| puts "  list #{index + 1}: #{reason}" }
    puts "Certificates kept: #{summary.kept}, expired: #{summary.expired}, " \
         "without a verified signer: #{summary.unverified}"

    destination = IdentityConfig.store.passport_chip_csca_bundle_path
    if destination.blank?
      abort 'passport_chip_csca_bundle_path is not set; nothing written'
    elsif store.certificates.empty?
      abort 'No certificate was kept; the existing file is left as it is'
    else
      temporary = "#{destination}.#{Process.pid}"
      File.write(temporary, store.to_pem)
      File.rename(temporary, destination)
      puts "Wrote #{destination}"
    end
  end
end
