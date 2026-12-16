import 'hub_dependencies.dart';

const Color hubAccent = Color(0xFF286F7D);

typedef HubSectionsBuilder = List<HubSectionModel> Function(
  BuildContext context,
);

class HubSectionModel {
  const HubSectionModel({
    required this.id,
    required this.title,
    required this.modules,
  });

  final String id;
  final String title;
  final List<HubModule> modules;
}

class HubModule {
  const HubModule({
    required this.id,
    required this.icon,
    required this.accent,
    required this.title,
    required this.subtitle,
    required this.builder,
    this.actions = const [],
    this.toolId,
  });

  final String id;
  final IconData icon;
  final Color accent;
  final String title;
  final String subtitle;
  final WidgetBuilder builder;
  final List<HubModule> actions;
  final String? toolId;
  String get routeId => toolId ?? id;

  void open(BuildContext context) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        settings: RouteSettings(name: '/tool/$routeId'),
        builder: builder,
      ),
    );
  }
}
