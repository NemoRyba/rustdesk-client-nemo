import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/common/widgets/nemo_gate.dart';
import 'package:flutter_hbb/desktop/pages/desktop_home_page.dart';
import 'package:flutter_hbb/desktop/pages/desktop_setting_page.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:get/get.dart';
import 'package:window_manager/window_manager.dart';
// import 'package:flutter/services.dart';

import '../../common/shared_state.dart';

class DesktopTabPage extends StatefulWidget {
  const DesktopTabPage({Key? key}) : super(key: key);

  @override
  State<DesktopTabPage> createState() => _DesktopTabPageState();

  static void onAddSetting(
      {SettingsTabKey initialPage = SettingsTabKey.general}) {
    // TBFDesk 1.4.28: no Settings while a gate covers the window (Sciter renders only the
    // gate card then). Also covers the ⋮ menu and DesktopSettingPage.switch2page.
    if (nemoGateActive.value) return;
    try {
      DesktopTabController tabController = Get.find<DesktopTabController>();
      tabController.add(TabInfo(
          key: kTabLabelSettingPage,
          label: kTabLabelSettingPage,
          selectedIcon: Icons.build_sharp,
          unselectedIcon: Icons.build_outlined,
          page: DesktopSettingPage(
            key: const ValueKey(kTabLabelSettingPage),
            initialTabkey: initialPage,
          )));
    } catch (e) {
      debugPrintStack(label: '$e');
    }
  }
}

class _DesktopTabPageState extends State<DesktopTabPage> {
  final tabController = DesktopTabController(tabType: DesktopTabType.main);
  Worker? _nemoGateWorker;

  _DesktopTabPageState() {
    RemoteCountState.init();
    Get.put<DesktopTabController>(tabController);
    tabController.add(TabInfo(
        key: kTabLabelHomePage,
        label: kTabLabelHomePage,
        selectedIcon: Icons.home_sharp,
        unselectedIcon: Icons.home_outlined,
        closable: false,
        // TBFDesk: device-key / claim / sign-in gates in front of the home page.
        page: NemoGate(
            key: const ValueKey(kTabLabelHomePage),
            child: DesktopHomePage())));
    if (bind.isIncomingOnly()) {
      tabController.onSelected = (key) {
        if (key == kTabLabelHomePage) {
          windowManager.setSize(getIncomingOnlyHomeSize());
          setResizable(false);
        } else {
          windowManager.setSize(getIncomingOnlySettingsSize());
          setResizable(true);
        }
      };
    }
  }

  @override
  void initState() {
    super.initState();
    // HardwareKeyboard.instance.addHandler(_handleKeyEvent);
    // TBFDesk 1.4.28: a gate coming up (sign-out, require-login policy, stale session,
    // claim refused, key removed) closes an open Settings tab, as Sciter's App.render
    // drops its settings dialog behind the gate card. remove(), not closeBy(): closeBy
    // asserts an onRemoved handler, which the main tab bar does not set.
    _nemoGateWorker = ever<bool>(nemoGateActive, (gated) {
      if (!gated) return;
      tabController.remove(tabController.state.value.tabs
          .indexWhere((tab) => tab.key == kTabLabelSettingPage));
    });
  }

  /*
  bool _handleKeyEvent(KeyEvent event) {
    if (!mouseIn && event is KeyDownEvent) {
      print('key down: ${event.logicalKey}');
      shouldBeBlocked(_block, canBeBlocked);
    }
    return false; // allow it to propagate
  }
  */

  @override
  void dispose() {
    // HardwareKeyboard.instance.removeHandler(_handleKeyEvent);
    _nemoGateWorker?.dispose();
    Get.delete<DesktopTabController>();

    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final tabWidget = Container(
        child: Scaffold(
            backgroundColor: Theme.of(context).colorScheme.background,
            body: DesktopTab(
              controller: tabController,
              // TBFDesk 1.4.28: no Settings icon while a gate covers the window.
              tail: Obx(() {
                final gated = nemoGateActive.value;
                return Offstage(
                  offstage:
                      gated || bind.isIncomingOnly() || bind.isDisableSettings(),
                  child: ActionIcon(
                    message: 'Settings',
                    icon: IconFont.menu,
                    onTap: DesktopTabPage.onAddSetting,
                    isClose: false,
                  ),
                );
              }),
            )));
    return isMacOS || kUseCompatibleUiMode
        ? tabWidget
        : Obx(
            () => DragToResizeArea(
              resizeEdgeSize: stateGlobal.resizeEdgeSize.value,
              enableResizeEdges: windowManagerEnableResizeEdges,
              child: tabWidget,
            ),
          );
  }
}
