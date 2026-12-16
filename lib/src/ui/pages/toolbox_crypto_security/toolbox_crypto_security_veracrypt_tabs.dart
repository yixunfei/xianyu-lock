import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';

class VeraCryptSectionTabs extends StatelessWidget {
  const VeraCryptSectionTabs({
    super.key,
    required this.selected,
    required this.onChanged,
    this.enabled = true,
  });

  final VeraCryptPageSection selected;
  final ValueChanged<VeraCryptPageSection> onChanged;
  final bool enabled;

  @override
  Widget build(BuildContext context) {
    return SegmentedButton<VeraCryptPageSection>(
      key: const ValueKey<String>('crypto_veracrypt_section_tabs'),
      expandedInsets: EdgeInsets.zero,
      showSelectedIcon: false,
      segments: <ButtonSegment<VeraCryptPageSection>>[
        ButtonSegment<VeraCryptPageSection>(
          value: VeraCryptPageSection.manage,
          enabled: enabled,
          icon: const Icon(Icons.folder_open_rounded),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.veracrypt.tab.manage'),
            key: const ValueKey<String>('crypto_veracrypt_manage_tab'),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
        ButtonSegment<VeraCryptPageSection>(
          value: VeraCryptPageSection.create,
          enabled: enabled,
          icon: const Icon(Icons.add_box_rounded),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.veracrypt.tab.create'),
            key: const ValueKey<String>('crypto_veracrypt_create_tab'),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
      selected: <VeraCryptPageSection>{selected},
      onSelectionChanged: enabled
          ? (selection) {
              if (selection.isNotEmpty) {
                onChanged(selection.single);
              }
            }
          : null,
    );
  }
}
