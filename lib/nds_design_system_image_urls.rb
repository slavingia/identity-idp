# frozen_string_literal: true

require 'propshaft/compiler'

# Propshaft compiler for the NDS stylesheets (nds_application.css, nds_print.css and the
# generated nds_dark_mode.css).
#
# Those bundles are compiled from identity-design-system's packages-nds sources, whose component
# styles reference the design system's mask icons relative to its own dist/assets/css/nds/ output,
# e.g. `url("../../img/nds-icons/library/chevron-down.svg")`, and its fonts the same way, e.g.
# `url("../../fonts/commit-mono/CommitMono.woff2")`. idp serves the bundles from
# /assets/, where that URL resolves to /img/nds-icons/... and 404s, so the icons (such as the
# accordion chevron) don't render.
#
# The design system's dist/assets/img and dist/assets/fonts directories are already on the asset
# load path (see config/initializers/assets.rb), so the icons and fonts are available under the
# logical paths nds-icons/..., commit-mono/... and inter/... . This compiler runs before
# Propshaft's CssAssetUrls and rewrites those URLs to that logical path, which CssAssetUrls then
# resolves to the digested asset as for any other asset URL. No icon files are copied into idp
# and the design system is not modified.
class NdsDesignSystemImageUrls < Propshaft::Compiler
  BUNDLES = %w[nds_application.css nds_print.css nds_dark_mode.css].freeze
  ASSET_DIRECTORIES = 'nds-icons|commit-mono|inter'
  URL_PATTERN =
    %r{url\(\s*(["']?)\.\./\.\./(?:img|fonts)/((?:#{ASSET_DIRECTORIES})/[^"'\s)]+)\1\s*\)}

  def compile(asset, input)
    return input unless BUNDLES.include?(asset.logical_path.to_s)

    input.gsub(URL_PATTERN) { %[url("/#{::Regexp.last_match(2)}")] }
  end

  # Lets the bundles' digests change when a referenced icon changes, as for other asset URLs.
  def referenced_by(asset, references: Set.new)
    return references unless BUNDLES.include?(asset.logical_path.to_s)

    asset.content.scan(URL_PATTERN).each do |_quote, path|
      referenced_asset = load_path.find(path.sub(/[#?].*\z/, ''))
      references << referenced_asset if referenced_asset
    end

    references
  end
end
