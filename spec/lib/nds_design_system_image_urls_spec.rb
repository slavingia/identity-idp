require 'rails_helper'

RSpec.describe NdsDesignSystemImageUrls do
  subject(:compiler) { described_class.new(Rails.application.assets) }

  let(:css) do
    <<~CSS
      .a { mask-image: url('../../img/nds-icons/library/chevron-down.svg'); }
      .b { background: url("../../img/nds-icons/symbols.svg#chevron-down"); }
      .c { background: url(../../img/hero.jpg); }
    CSS
  end

  def asset(logical_path)
    instance_double(Propshaft::Asset, logical_path: Pathname.new(logical_path), content: css)
  end

  describe '#compile' do
    it 'points the NDS bundle icon URLs at the design system icons on the load path' do
      output = compiler.compile(asset('nds_application.css'), css.dup)

      expect(output).to include('url("/nds-icons/library/chevron-down.svg")')
      expect(output).to include('url("/nds-icons/symbols.svg#chevron-down")')
      expect(output).to include('url(../../img/hero.jpg)')
    end

    it 'points the generated dark mode bundle icon URLs at the design system icons too' do
      output = compiler.compile(asset('nds_dark_mode.css'), css.dup)

      expect(output).to include('url("/nds-icons/library/chevron-down.svg")')
    end

    it 'leaves other stylesheets unchanged' do
      expect(compiler.compile(asset('application.css'), css.dup)).to eq(css)
    end
  end

  describe '#referenced_by' do
    it 'references the icons the NDS bundle uses' do
      references = compiler.referenced_by(asset('nds_print.css'))

      expect(references.map { |reference| reference.logical_path.to_s })
        .to contain_exactly('nds-icons/library/chevron-down.svg', 'nds-icons/symbols.svg')
    end
  end

  it 'runs before Propshaft resolves asset URLs' do
    css_compilers = Rails.application.config.assets.compilers
      .select { |mime_type, _klass| mime_type == 'text/css' }.map(&:last)

    expect(css_compilers.index(described_class))
      .to be < css_compilers.index(Propshaft::Compiler::CssAssetUrls)
  end
end
