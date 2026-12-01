import 'dart:convert';
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/widgets/audio_input.dart';
import 'package:flutter_hbb/common/widgets/dialog.dart';
import 'package:flutter_hbb/common/widgets/toolbar.dart';
import 'package:flutter_hbb/common/widgets/setting_widgets.dart';
import 'package:flutter_hbb/models/chat_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/utils/multi_window_manager.dart';
import 'package:flutter_hbb/plugin/widgets/desc_ui.dart';
import 'package:flutter_hbb/plugin/common.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:get/get.dart';
import 'package:provider/provider.dart';
import 'package:debounce_throttle/debounce_throttle.dart';
import 'package:desktop_multi_window/desktop_multi_window.dart';
import 'package:window_size/window_size.dart' as window_size;

import '../../common.dart';
import '../../models/model.dart';
import '../../models/platform_model.dart';
import '../../common/shared_state.dart';
import './popup_menu.dart';
import './kb_layout_type_chooser.dart';
import 'package:flutter_hbb/utils/scale.dart';
import 'package:flutter_hbb/common/widgets/custom_scale_base.dart';

class ToolbarState {
  late RxBool _pin;

  RxBool collapse = false.obs;
  RxBool hide = false.obs;

  // Track initialization state to prevent flickering
  final RxBool initialized = false.obs;
  bool _isInitializing = false;

  ToolbarState() {
    _pin = RxBool(false);
    final s = bind.getLocalFlutterOption(k: kOptionRemoteMenubarState);
    if (s.isEmpty) {
      return;
    }

    try {
      final m = jsonDecode(s);
      if (m != null) {
        _pin = RxBool(m['pin'] ?? false);
      }
    } catch (e) {
      debugPrint('Failed to decode toolbar state ${e.toString()}');
    }
  }

  bool get pin => _pin.value;

  /// Initialize all toolbar states from session options.
  /// This should be called once when the toolbar is first created.
  Future<void> init(SessionID sessionId) async {
    if (initialized.value || _isInitializing) return;
    _isInitializing = true;

    try {
      // Load both states in parallel for better performance
      final results = await Future.wait([
        bind.sessionGetToggleOption(
            sessionId: sessionId, arg: kOptionCollapseToolbar),
        bind.sessionGetToggleOption(
            sessionId: sessionId, arg: kOptionHideToolbar),
      ]);

      collapse.value = results[0] ?? false;
      hide.value = results[1] ?? false;
    } finally {
      _isInitializing = false;
      initialized.value = true;
    }
  }

  switchCollapse(SessionID sessionId) async {
    bind.sessionToggleOption(
        sessionId: sessionId, value: kOptionCollapseToolbar);
    collapse.value = !collapse.value;
  }

  // Switch hide state for entire toolbar visibility
  switchHide(SessionID sessionId) async {
    bind.sessionToggleOption(sessionId: sessionId, value: kOptionHideToolbar);
    hide.value = !hide.value;
  }

  switchPin() async {
    _pin.value = !_pin.value;
    // Save everytime changed, as this func will not be called frequently
    await _savePin();
  }

  setPin(bool v) async {
    if (_pin.value != v) {
      _pin.value = v;
      // Save everytime changed, as this func will not be called frequently
      await _savePin();
    }
  }

  _savePin() async {
    bind.setLocalFlutterOption(
        k: kOptionRemoteMenubarState, v: jsonEncode({'pin': _pin.value}));
  }
}

class _ToolbarTheme {
  static const Color blueColor = MyTheme.button;
  static const Color hoverBlueColor = MyTheme.accent;
  static Color inactiveColor = Colors.grey[800]!;
  static Color hoverInactiveColor = Colors.grey[850]!;

  static const Color redColor = Colors.redAccent;
  static const Color hoverRedColor = Colors.red;
  // kMinInteractiveDimension
  static const double height = 20.0;
  static const double dividerHeight = 12.0;

  static const double buttonSize = 32;
  static const double buttonHMargin = 2;
  static const double buttonVMargin = 6;
  static const double iconRadius = 8;
  static const double elevation = 3;

  static double dividerSpaceToAction = isWindows ? 8 : 14;

  static double menuBorderRadius = isWindows ? 5.0 : 7.0;
  static EdgeInsets menuPadding = isWindows
      ? EdgeInsets.fromLTRB(4, 12, 4, 12)
      : EdgeInsets.fromLTRB(6, 14, 6, 14);
  static const double menuButtonBorderRadius = 3.0;

  static Color borderColor(BuildContext context) =>
      MyTheme.color(context).border3 ?? MyTheme.border;

  static Color? dividerColor(BuildContext context) =>
      MyTheme.color(context).divider;

  static MenuStyle defaultMenuStyle(BuildContext context) => MenuStyle(
        side: MaterialStateProperty.all(BorderSide(
          width: 1,
          color: borderColor(context),
        )),
        shape: MaterialStatePropertyAll(RoundedRectangleBorder(
            borderRadius:
                BorderRadius.circular(_ToolbarTheme.menuBorderRadius))),
        padding: MaterialStateProperty.all(_ToolbarTheme.menuPadding),
      );
  static final defaultMenuButtonStyle = ButtonStyle(
    backgroundColor: MaterialStatePropertyAll(Colors.transparent),
    padding: MaterialStatePropertyAll(EdgeInsets.zero),
    overlayColor: MaterialStatePropertyAll(Colors.transparent),
  );

  static Widget borderWrapper(
      BuildContext context, Widget child, BorderRadius borderRadius) {
    return Container(
      decoration: BoxDecoration(
        border: Border.all(
          color: borderColor(context),
          width: 1,
        ),
        borderRadius: borderRadius,
      ),
      child: child,
    );
  }
}

typedef DismissFunc = void Function();

class RemoteMenuEntry {
  static MenuEntryButton<String> insertLock(
    SessionID sessionId,
    EdgeInsets? padding, {
    DismissFunc? dismissFunc,
    DismissCallback? dismissCallback,
  }) {
    return MenuEntryButton<String>(
      childBuilder: (TextStyle? style) => Text(
        translate('Insert Lock'),
        style: style,
      ),
      proc: () {
        bind.sessionLockScreen(sessionId: sessionId);
        if (dismissFunc != null) {
          dismissFunc();
        }
      },
      padding: padding,
      dismissOnClicked: true,
      dismissCallback: dismissCallback,
    );
  }

  static insertCtrlAltDel(
    SessionID sessionId,
    EdgeInsets? padding, {
    DismissFunc? dismissFunc,
    DismissCallback? dismissCallback,
  }) {
    return MenuEntryButton<String>(
      childBuilder: (TextStyle? style) => Text(
        translate("Insert Ctrl + Alt + Del"),
        style: style,
      ),
      proc: () {
        bind.sessionCtrlAltDel(sessionId: sessionId);
        if (dismissFunc != null) {
          dismissFunc();
        }
      },
      padding: padding,
      dismissOnClicked: true,
      dismissCallback: dismissCallback,
    );
  }
}

class RemoteToolbar extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ToolbarState state;
  final Function(int, Function(bool)) onEnterOrLeaveImageSetter;
  final Function(int) onEnterOrLeaveImageCleaner;
  final Function(VoidCallback) setRemoteState;
  // TBFDesk: this window was opened for a single display of a session that
  // lives in another window; the display-mode control belongs to that one.
  final bool nemoDisplayWindow;
  // TBFDesk 1.4.28: in such a display window, the session window that opened
  // it: "all displays in one window" is handed to it (Sciter remote.rs
  // #b-all -> main_action("all") -> remote.tis nemoDisplayWindowAction).
  final int? nemoOpenerWindowId;

  RemoteToolbar({
    Key? key,
    required this.id,
    required this.ffi,
    required this.state,
    required this.onEnterOrLeaveImageSetter,
    required this.onEnterOrLeaveImageCleaner,
    required this.setRemoteState,
    this.nemoDisplayWindow = false,
    this.nemoOpenerWindowId,
  }) : super(key: key);

  @override
  State<RemoteToolbar> createState() => _RemoteToolbarState();
}

class _RemoteToolbarState extends State<RemoteToolbar> {
  late Debouncer<int> _debouncerHide;
  bool _isCursorOverImage = false;
  final _fractionX = 0.5.obs;
  final _dragging = false.obs;

  int get windowId => stateGlobal.windowId;

  void _setFullscreen(bool v) {
    // TBFDesk: while spanning only the UI is full screen (R4, see
    // NemoDisplayMode._enterSpan); "exit full screen" leaves the span.
    final nemo = NemoDisplayMode.find(widget.ffi);
    if (nemo != null && nemo.mode.value == NemoDisplayMode.span) {
      if (!v) nemo.setMode(NemoDisplayMode.all);
      return;
    }
    stateGlobal.setFullscreen(v);
    // stateGlobal.fullscreen is RxBool now, no need to call setState.
    // setState(() {});
    if (!v) _fitAfterLeavingFullscreen();
  }

  // TBFDesk: leaving full screen restores the frame the window had before -- in "all"
  // mode the window opens full screen, and the frame it falls back to was sized for all
  // remote displays: larger than the monitor, partly off-screen (lab, Win11 VM: 1486x813
  // on an 800 px high monitor). A frame that does not fit its monitor is maximized there.
  void _fitAfterLeavingFullscreen() {
    Future.delayed(const Duration(milliseconds: 600), () async {
      if (stateGlobal.fullscreen.isTrue) return;
      final wc = WindowController.fromWindowId(windowId);
      if (await wc.isMaximized()) return;
      final f = await wc.getFrame();
      final screens = await getScreenRectList();
      if (screens.isEmpty) return;
      Rect? home;
      double best = -1;
      for (final s in screens) {
        final i = s.intersect(f);
        final area = (i.width > 0 && i.height > 0) ? i.width * i.height : 0.0;
        if (area > best) { best = area; home = s; }
      }
      if (home == null) return;
      final fits = f.width <= home.width + 16 && f.height <= home.height + 16 &&
          f.left >= home.left - 16 && f.top >= home.top - 16 &&
          f.right <= home.right + 16 && f.bottom <= home.bottom + 16;
      if (!fits) {
        debugPrint('left full screen with $f, larger than its monitor $home: maximize there');
        await tryMoveToScreenAndMaximize(home);
      }
    });
  }

  RxBool get collapse => widget.state.collapse;
  RxBool get hide => widget.state.hide;
  bool get pin => widget.state.pin;

  PeerInfo get pi => widget.ffi.ffiModel.pi;
  FfiModel get ffiModel => widget.ffi.ffiModel;

  triggerAutoHide() => _debouncerHide.value = _debouncerHide.value + 1;

  void _minimize() async =>
      await WindowController.fromWindowId(windowId).minimize();

  @override
  initState() {
    super.initState();

    WidgetsBinding.instance.addPostFrameCallback((_) async {
      _fractionX.value = double.tryParse(await bind.sessionGetOption(
                  sessionId: widget.ffi.sessionId,
                  arg: 'remote-menubar-drag-x') ??
              '0.5') ??
          0.5;
      // Initialize toolbar states (collapse, hide) from session options
      widget.state.init(widget.ffi.sessionId);
    });

    _debouncerHide = Debouncer<int>(
      Duration(milliseconds: 5000),
      onChanged: _debouncerHideProc,
      initialValue: 0,
    );

    widget.onEnterOrLeaveImageSetter(identityHashCode(this), (enter) {
      if (enter) {
        triggerAutoHide();
        _isCursorOverImage = true;
      } else {
        _isCursorOverImage = false;
      }
    });
  }

  _debouncerHideProc(int v) {
    if (!pin && collapse.isFalse && _isCursorOverImage && _dragging.isFalse) {
      collapse.value = true;
    }
  }

  @override
  dispose() {
    super.dispose();

    widget.onEnterOrLeaveImageCleaner(identityHashCode(this));
  }

  @override
  Widget build(BuildContext context) {
    return Obx(() {
      // Wait for initialization to complete to prevent flickering
      if (!widget.state.initialized.value) {
        return const SizedBox.shrink();
      }
      // If toolbar is hidden, return empty widget
      if (hide.value) {
        return const SizedBox.shrink();
      }
      final toolbar = Align(
        alignment: Alignment.topCenter,
        child: collapse.isFalse
            ? _buildToolbar(context)
            : _buildDraggableCollapse(context),
      );
      // TBFDesk: while spanning, centred on the leftmost monitor rather than
      // on the seam between two (R4, Sciter header.tis span_first_width).
      final span = widget.ffi.ffiModel.nemoSpan.value;
      if (span == null) return toolbar;
      // R24: on the monitor whose top edge the pointer last reached (default: leftmost)
      final k = widget.ffi.ffiModel.nemoSpanToolbarMonitor.value;
      final m = NemoSpanLayout.toLogical(
          k > 0 && k < span.all.length ? span.all[k] : span.firstMonitor);
      // TBFDesk 1.4.28: never outside the window -- clamped to the visible
      // body (the monitor rects are clipped to the window already, see
      // NemoDisplayMode._updateSpanLayout); nothing left: top centre.
      final box =
          m.shift(Offset(-CanvasModel.leftToEdge, -CanvasModel.topToEdge));
      return LayoutBuilder(builder: (context, constraints) {
        final body = Rect.fromLTWH(
            0,
            0,
            constraints.maxWidth.isFinite ? constraints.maxWidth : box.right,
            constraints.maxHeight.isFinite ? constraints.maxHeight : box.bottom);
        final r = box.intersect(body);
        if (r.width <= 0 || r.height <= 0) return toolbar;
        return Stack(children: [
          Positioned(
            left: r.left,
            top: r.top,
            width: r.width,
            height: r.height,
            child: toolbar,
          ),
        ]);
      });
    });
  }

  Widget _buildDraggableCollapse(BuildContext context) {
    return Obx(() {
      if (collapse.isFalse && _dragging.isFalse) {
        triggerAutoHide();
      }
      final borderRadius = BorderRadius.vertical(
        bottom: Radius.circular(5),
      );
      return Align(
        alignment: FractionalOffset(_fractionX.value, 0),
        child: Offstage(
          offstage: _dragging.isTrue,
          child: Material(
            elevation: _ToolbarTheme.elevation,
            shadowColor: MyTheme.color(context).shadow,
            borderRadius: borderRadius,
            child: _DraggableShowHide(
              id: widget.id,
              sessionId: widget.ffi.sessionId,
              dragging: _dragging,
              fractionX: _fractionX,
              toolbarState: widget.state,
              setFullscreen: _setFullscreen,
              setMinimize: _minimize,
              borderRadius: borderRadius,
            ),
          ),
        ),
      );
    });
  }

  Widget _buildToolbar(BuildContext context) {
    final List<Widget> toolbarItems = [];
    toolbarItems.add(_PinMenu(state: widget.state));
    // TBFDesk: Direct / Relay badge (R6, Sciter header.tis #conn-type).
    toolbarItems.add(_NemoConnTypeBadge(id: widget.id));
    if (!isWebDesktop) {
      toolbarItems.add(_MobileActionMenu(ffi: widget.ffi));
    }

    toolbarItems.add(Obx(() {
      if ((PrivacyModeState.find(widget.id).isEmpty ||
              allowDisplaySwitchInPrivacyMode(pi)) &&
          pi.displaysCount.value > 1) {
        return _MonitorMenu(
            id: widget.id,
            ffi: widget.ffi,
            setRemoteState: widget.setRemoteState,
            nemoOpenerWindowId: widget.nemoOpenerWindowId);
      } else {
        return Offstage();
      }
    }));
    // TBFDesk 1.4.28: a display window ("windows" mode) has no mode control,
    // but, like Sciter's display-window bar (remote.rs #b-all, title
    // nemo_mode_all_tip), one button that puts every display back into the
    // session window. Not in the monitor submenu only: there it is buried.
    final opener = widget.nemoOpenerWindowId;
    if (widget.ffi.connType == ConnType.defaultConn &&
        widget.nemoDisplayWindow &&
        opener != null &&
        !isWeb) {
      toolbarItems.add(Obx(() {
        if (PrivacyModeState.find(widget.id).isEmpty &&
            pi.displaysCount.value > 1 &&
            pi.isSupportMultiDisplay) {
          return _IconMenuButton(
            tooltip: 'nemo_mode_all_tip',
            icon: SizedBox(
              width: _ToolbarTheme.buttonSize,
              height: _ToolbarTheme.buttonSize,
              child: Center(
                  child: Icon(Icons.grid_view, size: 18, color: Colors.white)),
            ),
            color: _ToolbarTheme.blueColor,
            hoverColor: _ToolbarTheme.hoverBlueColor,
            onPressed: () async {
              if (await NemoDisplayMode.sendAllToOpener(widget.ffi, opener)) {
                return;
              }
              // The opener is not in "windows" (upstream individual display
              // windows): all displays in THIS window, as the tooltip says.
              openMonitorInTheSameTab(kAllDisplayValue, widget.ffi, pi);
            },
          );
        } else {
          return Offstage();
        }
      }));
    }
    // TBFDesk: display modes + display picker (R4).
    if (widget.ffi.connType == ConnType.defaultConn &&
        !widget.nemoDisplayWindow &&
        !isWeb) {
      toolbarItems.add(Obx(() {
        if (PrivacyModeState.find(widget.id).isEmpty &&
            pi.displaysCount.value > 1 &&
            pi.isSupportMultiDisplay) {
          return _NemoDisplayModeMenu(ffi: widget.ffi);
        } else {
          return Offstage();
        }
      }));
    }

    toolbarItems
        .add(_ControlMenu(id: widget.id, ffi: widget.ffi, state: widget.state));
    toolbarItems.add(_DisplayMenu(
      id: widget.id,
      ffi: widget.ffi,
      state: widget.state,
      setFullscreen: _setFullscreen,
    ));
    // Do not show keyboard for camera connection type.
    if (widget.ffi.connType == ConnType.defaultConn) {
      toolbarItems.add(_KeyboardMenu(id: widget.id, ffi: widget.ffi));
    }
    toolbarItems.add(_ChatMenu(id: widget.id, ffi: widget.ffi));
    // TBFDesk (P3): file transfer as a button of its own, next to chat (Sciter:
    // header.tis #nemo-transfer-file). Same as the control menu's "Transfer file".
    if (widget.ffi.connType == ConnType.defaultConn && isDesktop) {
      toolbarItems.add(_NemoTransferFileMenu(id: widget.id, ffi: widget.ffi));
    }
    if (!isWeb) {
      toolbarItems.add(_VoiceCallMenu(id: widget.id, ffi: widget.ffi));
    }
    if (!isWeb) toolbarItems.add(_RecordMenu());
    toolbarItems.add(_CloseMenu(id: widget.id, ffi: widget.ffi));
    final toolbarBorderRadius = BorderRadius.all(Radius.circular(4.0));
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Material(
          elevation: _ToolbarTheme.elevation,
          shadowColor: MyTheme.color(context).shadow,
          borderRadius: toolbarBorderRadius,
          color: Theme.of(context)
              .menuBarTheme
              .style
              ?.backgroundColor
              ?.resolve(MaterialState.values.toSet()),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Theme(
              data: themeData(),
              child: _ToolbarTheme.borderWrapper(
                  context,
                  Row(
                    children: [
                      SizedBox(width: _ToolbarTheme.buttonHMargin * 2),
                      ...toolbarItems,
                      SizedBox(width: _ToolbarTheme.buttonHMargin * 2)
                    ],
                  ),
                  toolbarBorderRadius),
            ),
          ),
        ),
        _buildDraggableCollapse(context),
      ],
    );
  }

  ThemeData themeData() {
    return Theme.of(context).copyWith(
      menuButtonTheme: MenuButtonThemeData(
        style: ButtonStyle(
          minimumSize: MaterialStatePropertyAll(Size(64, 32)),
          textStyle: MaterialStatePropertyAll(
            TextStyle(fontWeight: FontWeight.normal),
          ),
          shape: MaterialStatePropertyAll(RoundedRectangleBorder(
              borderRadius:
                  BorderRadius.circular(_ToolbarTheme.menuButtonBorderRadius))),
        ),
      ),
      dividerTheme: DividerThemeData(
        space: _ToolbarTheme.dividerSpaceToAction,
        color: _ToolbarTheme.dividerColor(context),
      ),
      menuBarTheme: MenuBarThemeData(
          style: MenuStyle(
        padding: MaterialStatePropertyAll(EdgeInsets.zero),
        elevation: MaterialStatePropertyAll(0),
        shape: MaterialStatePropertyAll(BeveledRectangleBorder()),
      ).copyWith(
              backgroundColor:
                  Theme.of(context).menuBarTheme.style?.backgroundColor)),
    );
  }
}

class _PinMenu extends StatelessWidget {
  final ToolbarState state;
  const _PinMenu({Key? key, required this.state}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    return Obx(
      () => _IconMenuButton(
        assetName: state.pin ? "assets/pinned.svg" : "assets/unpinned.svg",
        tooltip: state.pin ? 'Unpin Toolbar' : 'Pin Toolbar',
        onPressed: state.switchPin,
        color:
            state.pin ? _ToolbarTheme.blueColor : _ToolbarTheme.inactiveColor,
        hoverColor: state.pin
            ? _ToolbarTheme.hoverBlueColor
            : _ToolbarTheme.hoverInactiveColor,
      ),
    );
  }
}

class _MobileActionMenu extends StatelessWidget {
  final FFI ffi;
  const _MobileActionMenu({Key? key, required this.ffi}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    if (!ffi.ffiModel.isPeerAndroid) return Offstage();
    return Obx(() => _IconMenuButton(
          assetName: 'assets/actions_mobile.svg',
          tooltip: 'Mobile Actions',
          onPressed: () => ffi.dialogManager.setMobileActionsOverlayVisible(
              !ffi.dialogManager.mobileActionsOverlayVisible.value),
          color: ffi.dialogManager.mobileActionsOverlayVisible.isTrue
              ? _ToolbarTheme.blueColor
              : _ToolbarTheme.inactiveColor,
          hoverColor: ffi.dialogManager.mobileActionsOverlayVisible.isTrue
              ? _ToolbarTheme.hoverBlueColor
              : _ToolbarTheme.hoverInactiveColor,
        ));
  }
}

class _MonitorMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  final Function(VoidCallback) setRemoteState;
  // TBFDesk 1.4.28: see RemoteToolbar.nemoOpenerWindowId.
  final int? nemoOpenerWindowId;
  const _MonitorMenu({
    Key? key,
    required this.id,
    required this.ffi,
    required this.setRemoteState,
    this.nemoOpenerWindowId,
  }) : super(key: key);

  // TBFDesk 1.4.28: inline unless the user chose the submenu ('N'), see
  // nemoShowMonitorsToolbar.
  bool get showMonitorsToolbar => nemoShowMonitorsToolbar();

  bool get supportIndividualWindows =>
      !isWeb && ffi.ffiModel.pi.isSupportMultiDisplay;

  @override
  Widget build(BuildContext context) => showMonitorsToolbar
      ? buildMultiMonitorMenu(context)
      : Obx(() => buildMonitorMenu(context));

  Widget buildMonitorMenu(BuildContext context) {
    final width = SimpleWrapper<double>(0);
    final monitorsIcon =
        globalMonitorsWidget(width, Colors.white, Colors.black38);
    return _IconSubmenuButton(
        tooltip: 'Select Monitor',
        icon: monitorsIcon,
        ffi: ffi,
        width: width.value,
        color: _ToolbarTheme.blueColor,
        hoverColor: _ToolbarTheme.hoverBlueColor,
        menuStyle: MenuStyle(
            padding:
                MaterialStatePropertyAll(EdgeInsets.symmetric(horizontal: 6))),
        menuChildrenGetter: (_) => [buildMonitorSubmenuWidget(context)]);
  }

  Widget buildMultiMonitorMenu(BuildContext context) {
    return Row(children: buildMonitorList(context, true));
  }

  Widget buildMonitorSubmenuWidget(BuildContext context) {
    // TBFDesk 1.4.28: in a session window the checkbox is in the display-mode
    // menu (_NemoDisplayModeMenu); display windows keep it here.
    final withCheckbox =
        supportIndividualWindows && NemoDisplayMode.find(ffi) == null;
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Row(children: buildMonitorList(context, false)),
        withCheckbox ? Divider() : Offstage(),
        withCheckbox ? chooseDisplayBehavior(ffi) : Offstage(),
      ],
    );
  }

  // TBFDesk 1.4.28: static, shared with _NemoDisplayModeMenu.
  static Widget chooseDisplayBehavior(FFI ffi) {
    final value =
        bind.sessionGetDisplaysAsIndividualWindows(sessionId: ffi.sessionId) ==
            'Y';
    return CkbMenuButton(
        value: value,
        onChanged: (value) async {
          if (value == null) return;
          await bind.sessionSetDisplaysAsIndividualWindows(
              sessionId: ffi.sessionId, value: value ? 'Y' : 'N');
        },
        ffi: ffi,
        child: Text(translate('Show displays as individual windows')));
  }

  // TBFDesk 1.4.28: is display chip [i] (or the "all monitors" chip) lit?
  // Sciter header.tis lights every display on screen: in a multi-display mode
  // (all / span / windows) all the picked displays, not just one. The "all"
  // chip ("all displays in this window", see onPressed) only in all / span
  // while every display is picked: in "windows" its click leaves that mode.
  // Call inside an Obx: it reads the mode and the pick (Rx). A display
  // window has no NemoDisplayMode (find == null) and keeps the upstream rule
  // (its own display).
  bool _nemoIsShown(int i, int curDisplay) {
    final nemo = NemoDisplayMode.find(ffi);
    if (nemo != null && nemo.mode.value != NemoDisplayMode.single) {
      final sel = nemo.selectedDisplays();
      if (i == kAllDisplayValue) {
        final m = nemo.mode.value;
        return (m == NemoDisplayMode.all || m == NemoDisplayMode.span) &&
            sel.length == ffi.ffiModel.pi.displays.length;
      }
      return sel.contains(i);
    }
    return i == curDisplay;
  }

  buildOneMonitorButton(i, curDisplay) => Text(
        '${i + 1}',
        style: TextStyle(
          color: _nemoIsShown(i, curDisplay)
              ? _ToolbarTheme.blueColor
              : _ToolbarTheme.inactiveColor,
          fontSize: 12,
          fontWeight: FontWeight.bold,
        ),
      );

  List<Widget> buildMonitorList(BuildContext context, bool isMulti) {
    final List<Widget> monitorList = [];
    final pi = ffi.ffiModel.pi;

    buildMonitorButton(int i) => Obx(() {
          RxInt display = CurrentDisplayState.find(id);

          final isAllMonitors = i == kAllDisplayValue;
          final width = SimpleWrapper<double>(0);
          Widget? monitorsIcon;
          if (isAllMonitors) {
            monitorsIcon = globalMonitorsWidget(
                width, Colors.white, _ToolbarTheme.blueColor);
          }
          return _IconMenuButton(
            // TBFDesk: translated tooltips (R11). 1.4.28: in the top row too,
            // now the default place of the chips.
            tooltip: isAllMonitors
                ? 'nemo_pick_all'
                : '${translate('nemo_display')} ${i + 1}',
            hMargin: isMulti ? null : 6,
            vMargin: isMulti ? null : 12,
            topLevel: false,
            // TBFDesk 1.4.28: lit while on screen in any display mode.
            color: _nemoIsShown(i, display.value)
                ? _ToolbarTheme.blueColor
                : _ToolbarTheme.inactiveColor,
            hoverColor: _nemoIsShown(i, display.value)
                ? _ToolbarTheme.hoverBlueColor
                : _ToolbarTheme.hoverInactiveColor,
            width: isAllMonitors ? width.value : null,
            icon: isAllMonitors
                ? monitorsIcon
                : Container(
                    alignment: AlignmentDirectional.center,
                    constraints:
                        const BoxConstraints(minHeight: _ToolbarTheme.height),
                    child: Stack(
                      alignment: Alignment.center,
                      children: [
                        SvgPicture.asset(
                          "assets/screen.svg",
                          colorFilter:
                              ColorFilter.mode(Colors.white, BlendMode.srcIn),
                        ),
                        Obx(() => buildOneMonitorButton(i, display.value)),
                      ],
                    ),
                  ),
            onPressed: () => onPressed(i, pi, isMulti),
          );
        });

    for (int i = 0; i < pi.displays.length; i++) {
      monitorList.add(buildMonitorButton(i));
    }
    if (supportIndividualWindows && pi.displays.length > 1) {
      monitorList.add(buildMonitorButton(kAllDisplayValue));
    }
    return monitorList;
  }

  globalMonitorsWidget(
      SimpleWrapper<double> width, Color activeTextColor, Color activeBgColor) {
    getMonitors() {
      final pi = ffi.ffiModel.pi;
      RxInt display = CurrentDisplayState.find(id);
      final rect = ffi.ffiModel.globalDisplaysRect();
      if (rect == null) {
        return Offstage();
      }

      final hScale = _ToolbarTheme.buttonSize / rect.height * 0.75;
      final startX = (_ToolbarTheme.buttonSize - rect.height * hScale) * 0.5;
      // TBFDesk 1.4.28: the chips are in the top row by default; with many
      // displays side by side this map is at most three buttons wide, so
      // the row stays usable (it used to grow with the displays' width).
      const maxWidth = _ToolbarTheme.buttonSize * 3;
      final wScale = (maxWidth - startX * 2) / rect.width;
      final scale = wScale < hScale ? wScale : hScale;
      final startY = (_ToolbarTheme.buttonSize - rect.height * scale) * 0.5;

      final children = <Widget>[];
      for (var i = 0; i < pi.displays.length; i++) {
        final d = pi.displays[i];
        double s = d.scale;
        int dWidth = d.width.toDouble() ~/ s;
        int dHeight = d.height.toDouble() ~/ s;
        final fontSize = (dWidth * scale < dHeight * scale
                ? dWidth * scale
                : dHeight * scale) *
            0.65;
        children.add(Positioned(
          left: (d.x - rect.left) * scale + startX,
          top: (d.y - rect.top) * scale + startY,
          width: dWidth * scale,
          height: dHeight * scale,
          child: Container(
            decoration: BoxDecoration(
              border: Border.all(
                color: Colors.grey,
                width: 1.0,
              ),
              // TBFDesk 1.4.28: every display on screen, see _nemoIsShown.
              color: _nemoIsShown(i, display.value)
                  ? activeBgColor
                  : Colors.white,
            ),
            child: Center(
                child: Text(
              '${i + 1}',
              style: TextStyle(
                color: _nemoIsShown(i, display.value)
                    ? activeTextColor
                    : _ToolbarTheme.inactiveColor,
                fontSize: fontSize,
                fontWeight: FontWeight.bold,
              ),
            )),
          ),
        ));
      }
      width.value = rect.width * scale + startX * 2;
      return SizedBox(
        width: width.value,
        height: rect.height * scale + startY * 2,
        child: Stack(
          children: children,
        ),
      );
    }

    return Stack(
      alignment: Alignment.center,
      children: [
        SizedBox(height: _ToolbarTheme.buttonSize),
        getMonitors(),
      ],
    );
  }

  onPressed(int i, PeerInfo pi, bool isMulti) {
    if (!isMulti) {
      // If show monitors in toolbar(`buildMultiMonitorMenu()`), then the menu will dismiss automatically.
      _menuDismissCallback(ffi);
    }
    // TBFDesk: with the display-mode control (R4), a display chip in a
    // multi-display mode goes back to the single view of that display, and
    // the "all monitors" chip is the "all" mode.
    final nemo = NemoDisplayMode.find(ffi);
    if (nemo != null) {
      final individualWindows = pi.isSupportMultiDisplay &&
          bind.sessionGetDisplaysAsIndividualWindows(
                  sessionId: ffi.sessionId) ==
              'Y';
      if (i == kAllDisplayValue && !individualWindows) {
        // TBFDesk 1.4.28: "Show all displays" (tooltip nemo_pick_all, Sciter
        // header.tis #pick-all -> selectAllDisplays), so the chip is lit
        // afterwards; see NemoDisplayMode.showAllDisplays.
        nemo.showAllDisplays();
        return;
      }
      if (i != kAllDisplayValue && nemo.mode.value != NemoDisplayMode.single) {
        nemo.setMode(NemoDisplayMode.single, display: i);
        return;
      }
    }
    // TBFDesk 1.4.28: in a display window of "windows" mode the "all
    // monitors" chip puts every display back into the session window (Sciter
    // remote.rs #b-all -> main_action("all")), instead of showing them all
    // in this window while the session window stays in "windows".
    final opener = nemoOpenerWindowId;
    if (nemo == null && opener != null && i == kAllDisplayValue) {
      NemoDisplayMode.sendAllToOpener(ffi, opener).then((done) {
        if (!done) _switchDisplay(i, pi, isMulti);
      });
      return;
    }
    _switchDisplay(i, pi, isMulti);
  }

  // The upstream display switch (unchanged).
  void _switchDisplay(int i, PeerInfo pi, bool isMulti) {
    RxInt display = CurrentDisplayState.find(id);
    if (display.value != i) {
      final isChooseDisplayToOpenInNewWindow = pi.isSupportMultiDisplay &&
          bind.sessionGetDisplaysAsIndividualWindows(
                  sessionId: ffi.sessionId) ==
              'Y';
      if (isChooseDisplayToOpenInNewWindow) {
        openMonitorInNewTabOrWindow(i, ffi.id, pi);
      } else {
        openMonitorInTheSameTab(i, ffi, pi, updateCursorPos: !isMulti);
      }
    }
  }
}

class _ControlMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  final ToolbarState state;
  _ControlMenu(
      {Key? key, required this.id, required this.ffi, required this.state})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return _IconSubmenuButton(
        tooltip: 'Control Actions',
        svg: "assets/actions.svg",
        color: _ToolbarTheme.blueColor,
        hoverColor: _ToolbarTheme.hoverBlueColor,
        ffi: ffi,
        menuChildrenGetter: (_) => toolbarControls(context, id, ffi).map((e) {
              if (e.divider) {
                return Divider();
              } else {
                return MenuButton(
                    child: e.child,
                    onPressed: e.onPressed,
                    ffi: ffi,
                    trailingIcon: e.trailingIcon);
              }
            }).toList());
  }
}

class ScreenAdjustor {
  final String id;
  final FFI ffi;
  final VoidCallback cbExitFullscreen;
  window_size.Screen? _screen;

  ScreenAdjustor({
    required this.id,
    required this.ffi,
    required this.cbExitFullscreen,
  });

  bool get isFullscreen => stateGlobal.fullscreen.isTrue;
  int get windowId => stateGlobal.windowId;

  adjustWindow(BuildContext context) {
    return futureBuilder(
        future: isWindowCanBeAdjusted(),
        hasData: (data) {
          final visible = data as bool;
          if (!visible) return Offstage();
          return Column(
            children: [
              MenuButton(
                  child: Text(translate('Adjust Window')),
                  onPressed: () => doAdjustWindow(context),
                  ffi: ffi),
              Divider(),
            ],
          );
        });
  }

  doAdjustWindow(BuildContext context) async {
    await updateScreen();
    if (_screen != null) {
      cbExitFullscreen();
      double scale = _screen!.scaleFactor;
      final wndRect = await WindowController.fromWindowId(windowId).getFrame();
      final mediaSize = MediaQueryData.fromView(View.of(context)).size;
      // On windows, wndRect is equal to GetWindowRect and mediaSize is equal to GetClientRect.
      // https://stackoverflow.com/a/7561083
      double magicWidth =
          wndRect.right - wndRect.left - mediaSize.width * scale;
      double magicHeight =
          wndRect.bottom - wndRect.top - mediaSize.height * scale;
      final canvasModel = ffi.canvasModel;
      final width = (canvasModel.getDisplayWidth() * canvasModel.scale +
                  CanvasModel.leftToEdge +
                  CanvasModel.rightToEdge) *
              scale +
          magicWidth;
      final height = (canvasModel.getDisplayHeight() * canvasModel.scale +
                  CanvasModel.topToEdge +
                  CanvasModel.bottomToEdge) *
              scale +
          magicHeight;
      double left = wndRect.left + (wndRect.width - width) / 2;
      double top = wndRect.top + (wndRect.height - height) / 2;

      Rect frameRect = _screen!.frame;
      if (!isFullscreen) {
        frameRect = _screen!.visibleFrame;
      }
      if (left < frameRect.left) {
        left = frameRect.left;
      }
      if (top < frameRect.top) {
        top = frameRect.top;
      }
      if ((left + width) > frameRect.right) {
        left = frameRect.right - width;
      }
      if ((top + height) > frameRect.bottom) {
        top = frameRect.bottom - height;
      }
      await WindowController.fromWindowId(windowId)
          .setFrame(Rect.fromLTWH(left, top, width, height));
      stateGlobal.setMaximized(false);
    }
  }

  updateScreen() async {
    final String info =
        isWeb ? screenInfo : await _getScreenInfoDesktop() ?? '';
    if (info.isEmpty) {
      _screen = null;
    } else {
      final screenMap = jsonDecode(info);
      _screen = window_size.Screen(
          Rect.fromLTRB(screenMap['frame']['l'], screenMap['frame']['t'],
              screenMap['frame']['r'], screenMap['frame']['b']),
          Rect.fromLTRB(
              screenMap['visibleFrame']['l'],
              screenMap['visibleFrame']['t'],
              screenMap['visibleFrame']['r'],
              screenMap['visibleFrame']['b']),
          screenMap['scaleFactor']);
    }
  }

  _getScreenInfoDesktop() async {
    final v = await rustDeskWinManager.call(
        WindowType.Main, kWindowGetWindowInfo, '');
    return v.result;
  }

  Future<bool> isWindowCanBeAdjusted() async {
    final viewStyle =
        await bind.sessionGetViewStyle(sessionId: ffi.sessionId) ?? '';
    if (viewStyle != kRemoteViewStyleOriginal) {
      return false;
    }
    // TBFDesk 1.4.28: all / span / windows fit the picture to the window
    // (FfiModel.nemoForceFit): no "adjust window" to the remote size there.
    if (ffi.ffiModel.nemoForceFit) {
      return false;
    }
    if (!isWeb) {
      final remoteCount = RemoteCountState.find().value;
      if (remoteCount != 1) {
        return false;
      }
    }
    if (_screen == null) {
      return false;
    }
    final scale = kIgnoreDpi ? 1.0 : _screen!.scaleFactor;
    double selfWidth = _screen!.visibleFrame.width;
    double selfHeight = _screen!.visibleFrame.height;
    if (isFullscreen) {
      selfWidth = _screen!.frame.width;
      selfHeight = _screen!.frame.height;
    }

    final canvasModel = ffi.canvasModel;
    final displayWidth = canvasModel.getDisplayWidth();
    final displayHeight = canvasModel.getDisplayHeight();
    final requiredWidth =
        CanvasModel.leftToEdge + displayWidth + CanvasModel.rightToEdge;
    final requiredHeight =
        CanvasModel.topToEdge + displayHeight + CanvasModel.bottomToEdge;
    return selfWidth > (requiredWidth * scale) &&
        selfHeight > (requiredHeight * scale);
  }
}

class _DisplayMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ToolbarState state;
  final Function(bool) setFullscreen;
  final Widget pluginItem;
  _DisplayMenu(
      {Key? key,
      required this.id,
      required this.ffi,
      required this.state,
      required this.setFullscreen})
      : pluginItem = LocationItem.createLocationItem(
          id,
          ffi,
          kLocationClientRemoteToolbarDisplay,
          true,
        ),
        super(key: key);

  @override
  State<_DisplayMenu> createState() => _DisplayMenuState();
}

class _DisplayMenuState extends State<_DisplayMenu> {
  final RxInt _customPercent = 100.obs;
  late final ScreenAdjustor _screenAdjustor = ScreenAdjustor(
    id: widget.id,
    ffi: widget.ffi,
    cbExitFullscreen: () => widget.setFullscreen(false),
  );

  int get windowId => stateGlobal.windowId;
  Map<String, bool> get perms => widget.ffi.ffiModel.permissions;
  PeerInfo get pi => widget.ffi.ffiModel.pi;
  FfiModel get ffiModel => widget.ffi.ffiModel;
  FFI get ffi => widget.ffi;
  String get id => widget.id;

  @override
  void initState() {
    super.initState();
    // Initialize custom percent from stored option once
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      try {
        final v = await getSessionCustomScalePercent(widget.ffi.sessionId);
        if (_customPercent.value != v) {
          _customPercent.value = v;
        }
      } catch (_) {}
    });
  }

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    _screenAdjustor.updateScreen();
    menuChildrenGetter(_IconSubmenuButtonState state) {
      final menuChildren = <Widget>[
        _screenAdjustor.adjustWindow(context),
        viewStyle(customPercent: _customPercent),
        scrollStyle(state, colorScheme),
        imageQuality(),
        codec(),
        if (ffi.connType == ConnType.defaultConn)
          _ResolutionsMenu(
            id: widget.id,
            ffi: widget.ffi,
            screenAdjustor: _screenAdjustor,
          ),
        if (showVirtualDisplayMenu(ffi) && ffi.connType == ConnType.defaultConn)
          _SubmenuButton(
            ffi: widget.ffi,
            menuChildren: getVirtualDisplayMenuChildren(ffi, id, null),
            child: Text(translate("Virtual display")),
          ),
        if (ffi.connType == ConnType.defaultConn) cursorToggles(),
        Divider(),
        toggles(),
      ];
      // privacy mode
      // TBFDesk: toolbarPrivacyMode() returns nothing unless privacy mode is
      // already active on the peer (removed from the UI, R8).
      final privacyModeState = PrivacyModeState.find(id);
      if (ffi.connType == ConnType.defaultConn &&
          (pi.features.privacyMode || privacyModeState.isNotEmpty) &&
          (ffiModel.keyboard || privacyModeState.isNotEmpty)) {
        final privacyModeList =
            toolbarPrivacyMode(privacyModeState, context, id, ffi);
        if (privacyModeList.length == 1) {
          menuChildren.add(CkbMenuButton(
              value: privacyModeList[0].value,
              onChanged: privacyModeList[0].onChanged,
              child: privacyModeList[0].child,
              ffi: ffi));
        } else if (privacyModeList.length > 1) {
          menuChildren.addAll([
            Divider(),
            _SubmenuButton(
                ffi: widget.ffi,
                child: Text(translate('Privacy mode')),
                menuChildren: privacyModeList
                    .map((e) => CkbMenuButton(
                        value: e.value,
                        onChanged: e.onChanged,
                        child: e.child,
                        ffi: ffi))
                    .toList()),
          ]);
        }
      }
      if (ffi.connType == ConnType.defaultConn) {
        menuChildren.add(widget.pluginItem);
      }
      return menuChildren;
    }

    return _IconSubmenuButton(
      tooltip: 'Display Settings',
      svg: "assets/display.svg",
      ffi: widget.ffi,
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
      menuChildrenGetter: menuChildrenGetter,
    );
  }

  viewStyle({required RxInt customPercent}) {
    return futureBuilder(
        future: toolbarViewStyle(context, widget.id, widget.ffi),
        hasData: (data) {
          final v = data as List<TRadioMenu<String>>;
          final bool isCustomSelected = v.isNotEmpty
              ? v.first.groupValue == kRemoteViewStyleCustom
              : false;
          return Column(children: [
            ...v.map((e) {
              final isCustom = e.value == kRemoteViewStyleCustom;
              final child =
                  isCustom ? Text(translate('Scale custom')) : e.child;
              // Whether the current selection is already custom
              final bool isGroupCustomSelected =
                  e.groupValue == kRemoteViewStyleCustom;
              // Keep menu open when switching INTO custom so the slider is visible immediately
              final bool keepOpenForThisItem =
                  isCustom && !isGroupCustomSelected;
              return RdoMenuButton<String>(
                  value: e.value,
                  groupValue: e.groupValue,
                  onChanged: (value) {
                    // Perform the original change
                    e.onChanged?.call(value);
                    // Only force a rebuild when we keep the menu open to reveal the slider
                    if (keepOpenForThisItem) {
                      setState(() {});
                    }
                  },
                  child: child,
                  ffi: ffi,
                  // When entering custom, keep submenu open to show the slider controls
                  closeOnActivate: !keepOpenForThisItem);
            }).toList(),
            // Only show a divider when custom is NOT selected
            if (!isCustomSelected) Divider(),
            _customControlsIfCustomSelected(
                onChanged: (v) => customPercent.value = v),
          ]);
        });
  }

  Widget _customControlsIfCustomSelected({ValueChanged<int>? onChanged}) {
    return futureBuilder(future: () async {
      final current = await bind.sessionGetViewStyle(sessionId: ffi.sessionId);
      return current == kRemoteViewStyleCustom;
    }(), hasData: (data) {
      final isCustom = data as bool;
      return AnimatedSwitcher(
        duration: Duration(milliseconds: 220),
        switchInCurve: Curves.easeOut,
        switchOutCurve: Curves.easeIn,
        child: isCustom
            ? _CustomScaleMenuControls(ffi: ffi, onChanged: onChanged)
            : SizedBox.shrink(),
      );
    });
  }

  scrollStyle(_IconSubmenuButtonState state, ColorScheme colorScheme) {
    return futureBuilder(future: () async {
      final viewStyle =
          await bind.sessionGetViewStyle(sessionId: ffi.sessionId) ?? '';
      final visible = isScrollableViewStyle(viewStyle);
      final scrollStyle =
          await bind.sessionGetScrollStyle(sessionId: ffi.sessionId) ?? '';
      final edgeScrollEdgeThickness = await bind
          .sessionGetEdgeScrollEdgeThickness(sessionId: ffi.sessionId);
      return {
        'visible': visible,
        'scrollStyle': scrollStyle,
        'edgeScrollEdgeThickness': edgeScrollEdgeThickness,
      };
    }(), hasData: (data) {
      final visible = data['visible'] as bool;
      if (!visible) return Offstage();
      final groupValue = data['scrollStyle'] as String;
      final edgeScrollEdgeThickness = data['edgeScrollEdgeThickness'] as int;

      onChangeScrollStyle(String? value) async {
        if (value == null) return;
        await bind.sessionSetScrollStyle(
            sessionId: ffi.sessionId, value: value);
        widget.ffi.canvasModel.updateScrollStyle();
        state.setState(() {});
      }

      onChangeEdgeScrollEdgeThickness(double? value) async {
        if (value == null) return;
        final newThickness = value.round();
        await bind.sessionSetEdgeScrollEdgeThickness(
            sessionId: ffi.sessionId, value: newThickness);
        widget.ffi.canvasModel.updateEdgeScrollEdgeThickness(newThickness);
        state.setState(() {});
      }

      return Obx(() => Column(children: [
            RdoMenuButton<String>(
              child: Text(translate('ScrollAuto')),
              value: kRemoteScrollStyleAuto,
              groupValue: groupValue,
              onChanged: widget.ffi.canvasModel.imageOverflow.value
                  ? (value) => onChangeScrollStyle(value)
                  : null,
              closeOnActivate: groupValue != kRemoteScrollStyleEdge,
              ffi: widget.ffi,
            ),
            RdoMenuButton<String>(
              child: Text(translate('Scrollbar')),
              value: kRemoteScrollStyleBar,
              groupValue: groupValue,
              onChanged: widget.ffi.canvasModel.imageOverflow.value
                  ? (value) => onChangeScrollStyle(value)
                  : null,
              closeOnActivate: groupValue != kRemoteScrollStyleEdge,
              ffi: widget.ffi,
            ),
            if (!isWeb) ...[
              RdoMenuButton<String>(
                child: Text(translate('ScrollEdge')),
                value: kRemoteScrollStyleEdge,
                groupValue: groupValue,
                closeOnActivate: false,
                onChanged: widget.ffi.canvasModel.imageOverflow.value
                    ? (value) => onChangeScrollStyle(value)
                    : null,
                ffi: widget.ffi,
              ),
              Offstage(
                  offstage: groupValue != kRemoteScrollStyleEdge,
                  child: EdgeThicknessControl(
                    value: edgeScrollEdgeThickness.toDouble(),
                    onChanged: onChangeEdgeScrollEdgeThickness,
                    colorScheme: colorScheme,
                  )),
            ],
            Divider(),
          ]));
    });
  }

  imageQuality() {
    return futureBuilder(
        future: toolbarImageQuality(context, widget.id, widget.ffi),
        hasData: (data) {
          final v = data as List<TRadioMenu<String>>;
          return _SubmenuButton(
            ffi: widget.ffi,
            child: Text(translate('Image Quality')),
            menuChildren: v
                .map((e) => RdoMenuButton<String>(
                    value: e.value,
                    groupValue: e.groupValue,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList(),
          );
        });
  }

  codec() {
    return futureBuilder(
        future: toolbarCodec(context, id, ffi),
        hasData: (data) {
          final v = data as List<TRadioMenu<String>>;
          if (v.isEmpty) return Offstage();

          return _SubmenuButton(
              ffi: widget.ffi,
              child: Text(translate('Codec')),
              menuChildren: v
                  .map((e) => RdoMenuButton(
                      value: e.value,
                      groupValue: e.groupValue,
                      onChanged: e.onChanged,
                      child: e.child,
                      ffi: ffi))
                  .toList());
        });
  }

  cursorToggles() {
    return futureBuilder(
        future: toolbarCursor(context, id, ffi),
        hasData: (data) {
          final v = data as List<TToggleMenu>;
          if (v.isEmpty) return Offstage();
          return Column(children: [
            Divider(),
            ...v
                .map((e) => CkbMenuButton(
                    value: e.value,
                    onChanged: e.onChanged,
                    child: e.child,
                    ffi: ffi))
                .toList(),
          ]);
        });
  }

  toggles() {
    return futureBuilder(
        future: toolbarDisplayToggle(context, id, ffi),
        hasData: (data) {
          final v = data as List<TToggleMenu>;
          if (v.isEmpty) return Offstage();
          return Column(
              children: v
                  .map((e) => CkbMenuButton(
                      value: e.value,
                      onChanged: e.onChanged,
                      child: e.child,
                      ffi: ffi))
                  .toList());
        });
  }
}

class _CustomScaleMenuControls extends StatefulWidget {
  final FFI ffi;
  final ValueChanged<int>? onChanged;
  const _CustomScaleMenuControls({Key? key, required this.ffi, this.onChanged})
      : super(key: key);

  @override
  State<_CustomScaleMenuControls> createState() =>
      _CustomScaleMenuControlsState();
}

class _CustomScaleMenuControlsState
    extends CustomScaleControls<_CustomScaleMenuControls> {
  @override
  FFI get ffi => widget.ffi;

  @override
  ValueChanged<int>? get onScaleChanged => widget.onChanged;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    const smallBtnConstraints = BoxConstraints(minWidth: 28, minHeight: 28);

    final sliderControl = Semantics(
      label: translate('Custom scale slider'),
      value: '$scaleValue%',
      child: SliderTheme(
        data: SliderTheme.of(context).copyWith(
          activeTrackColor: colorScheme.primary,
          thumbColor: colorScheme.primary,
          overlayColor: colorScheme.primary.withOpacity(0.1),
          showValueIndicator: ShowValueIndicator.never,
          thumbShape: _RectValueThumbShape(
            min: CustomScaleControls.minPercent.toDouble(),
            max: CustomScaleControls.maxPercent.toDouble(),
            width: 52,
            height: 24,
            radius: 4,
            displayValueForNormalized: (t) => mapPosToPercent(t),
          ),
        ),
        child: Slider(
          value: scalePos,
          min: 0.0,
          max: 1.0,
          // Use a wide range of divisions (calculated as (CustomScaleControls.maxPercent - CustomScaleControls.minPercent)) to provide ~1% precision increments.
          // This allows users to set precise scale values. Lower values would require more fine-tuning via the +/- buttons, which is undesirable for big ranges.
          divisions:
              (CustomScaleControls.maxPercent - CustomScaleControls.minPercent)
                  .round(),
          onChanged: onSliderChanged,
        ),
      ),
    );

    return Column(children: [
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12.0),
        child: Row(children: [
          Tooltip(
            message: translate('Decrease'),
            child: IconButton(
              iconSize: 16,
              padding: EdgeInsets.all(1),
              constraints: smallBtnConstraints,
              icon: const Icon(Icons.remove),
              onPressed: () => nudgeScale(-1),
            ),
          ),
          Expanded(child: sliderControl),
          Tooltip(
            message: translate('Increase'),
            child: IconButton(
              iconSize: 16,
              padding: EdgeInsets.all(1),
              constraints: smallBtnConstraints,
              icon: const Icon(Icons.add),
              onPressed: () => nudgeScale(1),
            ),
          ),
        ]),
      ),
      Divider(),
    ]);
  }
}

// Lightweight rectangular thumb that paints the current percentage.
// Stateless and uses only SliderTheme colors; avoids allocations beyond a TextPainter per frame.
class _RectValueThumbShape extends SliderComponentShape {
  final double min;
  final double max;
  final double width;
  final double height;
  final double radius;
  final String unit;
  // Optional mapper to compute display value from normalized position [0,1]
  // If null, falls back to linear interpolation between min and max.
  final int Function(double normalized)? displayValueForNormalized;

  const _RectValueThumbShape({
    required this.min,
    required this.max,
    required this.width,
    required this.height,
    required this.radius,
    this.displayValueForNormalized,
    this.unit = '%',
  });

  @override
  Size getPreferredSize(bool isEnabled, bool isDiscrete) {
    return Size(width, height);
  }

  @override
  void paint(
    PaintingContext context,
    Offset center, {
    required Animation<double> activationAnimation,
    required Animation<double> enableAnimation,
    required bool isDiscrete,
    required TextPainter labelPainter,
    required RenderBox parentBox,
    required SliderThemeData sliderTheme,
    required TextDirection textDirection,
    required double value,
    required double textScaleFactor,
    required Size sizeWithOverflow,
  }) {
    final Canvas canvas = context.canvas;

    // Resolve color based on enabled/disabled animation, with safe fallbacks.
    final ColorTween colorTween = ColorTween(
      begin: sliderTheme.disabledThumbColor,
      end: sliderTheme.thumbColor,
    );
    final Color? evaluatedColor = colorTween.evaluate(enableAnimation);
    final Color? thumbColor = sliderTheme.thumbColor;
    final Color fillColor = evaluatedColor ?? thumbColor ?? Colors.blueAccent;

    final RRect rrect = RRect.fromRectAndRadius(
      Rect.fromCenter(center: center, width: width, height: height),
      Radius.circular(radius),
    );
    final Paint paint = Paint()..color = fillColor;
    canvas.drawRRect(rrect, paint);

    // Compute displayed value from normalized slider value.
    final int displayValue = displayValueForNormalized != null
        ? displayValueForNormalized!(value)
        : (min + value * (max - min)).round();
    final TextSpan span = TextSpan(
      text: '$displayValue$unit',
      style: const TextStyle(
        color: Colors.white,
        fontSize: 12,
        fontWeight: FontWeight.w600,
      ),
    );
    final TextPainter tp = TextPainter(
      text: span,
      textAlign: TextAlign.center,
      textDirection: textDirection,
    );
    tp.layout(maxWidth: width - 4);
    tp.paint(
        canvas, Offset(center.dx - tp.width / 2, center.dy - tp.height / 2));
  }
}

class _ResolutionsMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  final ScreenAdjustor screenAdjustor;

  _ResolutionsMenu({
    Key? key,
    required this.id,
    required this.ffi,
    required this.screenAdjustor,
  }) : super(key: key);

  @override
  State<_ResolutionsMenu> createState() => _ResolutionsMenuState();
}

const double _kCustomResolutionEditingWidth = 42;
const _kCustomResolutionValue = 'custom';

class _ResolutionsMenuState extends State<_ResolutionsMenu> {
  String _groupValue = '';
  Resolution? _localResolution;

  late final TextEditingController _customWidth =
      TextEditingController(text: rect?.width.toInt().toString() ?? '');
  late final TextEditingController _customHeight =
      TextEditingController(text: rect?.height.toInt().toString() ?? '');

  FFI get ffi => widget.ffi;
  PeerInfo get pi => widget.ffi.ffiModel.pi;
  FfiModel get ffiModel => widget.ffi.ffiModel;
  Rect? get rect => scaledRect();
  List<Resolution> get resolutions => pi.resolutions;
  bool get isWayland => bind.mainCurrentIsWayland();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _getLocalResolutionWayland();
    });
  }

  Rect? scaledRect() {
    final scale = pi.scaleOfDisplay(pi.currentDisplay);
    final rect = ffiModel.rect;
    if (rect == null) {
      return null;
    }
    return Rect.fromLTWH(
      rect.left,
      rect.top,
      rect.width / scale,
      rect.height / scale,
    );
  }

  @override
  Widget build(BuildContext context) {
    final isVirtualDisplay = ffiModel.isVirtualDisplayResolution;
    final visible = ffiModel.keyboard &&
        (isVirtualDisplay || resolutions.length > 1) &&
        pi.currentDisplay != kAllDisplayValue;
    if (!visible) return Offstage();
    final showOriginalBtn =
        ffiModel.isOriginalResolutionSet && !ffiModel.isOriginalResolution;
    final showFitLocalBtn = !_isRemoteResolutionFitLocal();
    _setGroupValue();
    return _SubmenuButton(
      ffi: widget.ffi,
      menuChildren: <Widget>[
            _OriginalResolutionMenuButton(context, showOriginalBtn),
            _FitLocalResolutionMenuButton(context, showFitLocalBtn),
            _customResolutionMenuButton(context, isVirtualDisplay),
            _menuDivider(showOriginalBtn, showFitLocalBtn, isVirtualDisplay),
          ] +
          _supportedResolutionMenuButtons(),
      child: Text(translate("Resolution")),
    );
  }

  _setGroupValue() {
    if (pi.currentDisplay == kAllDisplayValue) {
      return;
    }
    final lastGroupValue =
        stateGlobal.getLastResolutionGroupValue(widget.id, pi.currentDisplay);
    if (lastGroupValue == _kCustomResolutionValue) {
      _groupValue = _kCustomResolutionValue;
    } else {
      _groupValue =
          '${(rect?.width ?? 0).toInt()}x${(rect?.height ?? 0).toInt()}';
    }
  }

  _menuDivider(
      bool showOriginalBtn, bool showFitLocalBtn, bool isVirtualDisplay) {
    return Offstage(
      offstage: !(showOriginalBtn || showFitLocalBtn || isVirtualDisplay),
      child: Divider(),
    );
  }

  Future<void> _getLocalResolutionWayland() async {
    if (!isWayland) return _getLocalResolution();
    final window = await window_size.getWindowInfo();
    final screen = window.screen;
    if (screen != null) {
      setState(() {
        _localResolution = Resolution(
          screen.frame.width.toInt(),
          screen.frame.height.toInt(),
        );
      });
    }
  }

  _getLocalResolution() {
    _localResolution = null;
    final String mainDisplay = bind.mainGetMainDisplay();
    if (mainDisplay.isNotEmpty) {
      try {
        final display = json.decode(mainDisplay);
        if (display['w'] != null && display['h'] != null) {
          _localResolution = Resolution(display['w'], display['h']);
          if (isWeb) {
            if (display['scaleFactor'] != null) {
              _localResolution = Resolution(
                (display['w'] / display['scaleFactor']).toInt(),
                (display['h'] / display['scaleFactor']).toInt(),
              );
            }
          }
        }
      } catch (e) {
        debugPrint('Failed to decode $mainDisplay, $e');
      }
    }
  }

  // This widget has been unmounted, so the State no longer has a context
  _onChanged(String? value) async {
    if (pi.currentDisplay == kAllDisplayValue) {
      return;
    }
    stateGlobal.setLastResolutionGroupValue(
        widget.id, pi.currentDisplay, value);
    if (value == null) return;

    int? w;
    int? h;
    if (value == _kCustomResolutionValue) {
      w = int.tryParse(_customWidth.text);
      h = int.tryParse(_customHeight.text);
    } else {
      final list = value.split('x');
      if (list.length == 2) {
        w = int.tryParse(list[0]);
        h = int.tryParse(list[1]);
      }
    }

    if (w != null && h != null) {
      if (w != rect?.width.toInt() || h != rect?.height.toInt()) {
        await _changeResolution(w, h);
      }
    }
  }

  _changeResolution(int w, int h) async {
    if (pi.currentDisplay == kAllDisplayValue) {
      return;
    }
    await bind.sessionChangeResolution(
      sessionId: ffi.sessionId,
      display: pi.currentDisplay,
      width: w,
      height: h,
    );
    Future.delayed(Duration(seconds: 3), () async {
      final rect = ffiModel.rect;
      if (rect == null) {
        return;
      }
      if (w == rect.width.toInt() && h == rect.height.toInt()) {
        if (await widget.screenAdjustor.isWindowCanBeAdjusted()) {
          widget.screenAdjustor.doAdjustWindow(context);
        }
      }
    });
  }

  Widget _OriginalResolutionMenuButton(
      BuildContext context, bool showOriginalBtn) {
    final display = pi.tryGetDisplayIfNotAllDisplay();
    if (display == null) {
      return Offstage();
    }
    if (!resolutions.any((e) =>
        e.width == display.originalWidth &&
        e.height == display.originalHeight)) {
      return Offstage();
    }
    return Offstage(
      offstage: !showOriginalBtn,
      child: MenuButton(
        onPressed: () =>
            _changeResolution(display.originalWidth, display.originalHeight),
        ffi: widget.ffi,
        child: Text(
            '${translate('resolution_original_tip')} ${display.originalWidth}x${display.originalHeight}'),
      ),
    );
  }

  Widget _FitLocalResolutionMenuButton(
      BuildContext context, bool showFitLocalBtn) {
    return Offstage(
      offstage: !showFitLocalBtn,
      child: MenuButton(
        onPressed: () {
          final resolution = _getBestFitResolution();
          if (resolution != null) {
            _changeResolution(resolution.width, resolution.height);
          }
        },
        ffi: widget.ffi,
        child: Text(
            '${translate('resolution_fit_local_tip')} ${_localResolution?.width ?? 0}x${_localResolution?.height ?? 0}'),
      ),
    );
  }

  Widget _customResolutionMenuButton(BuildContext context, isVirtualDisplay) {
    return Offstage(
      offstage: !isVirtualDisplay,
      child: RdoMenuButton(
        value: _kCustomResolutionValue,
        groupValue: _groupValue,
        onChanged: (String? value) => _onChanged(value),
        ffi: widget.ffi,
        child: Row(
          children: [
            Text('${translate('resolution_custom_tip')} '),
            SizedBox(
              width: _kCustomResolutionEditingWidth,
              child: _resolutionInput(_customWidth),
            ),
            Text(' x '),
            SizedBox(
              width: _kCustomResolutionEditingWidth,
              child: _resolutionInput(_customHeight),
            ),
          ],
        ),
      ),
    );
  }

  Widget _resolutionInput(TextEditingController controller) {
    return TextField(
      decoration: InputDecoration(
        border: InputBorder.none,
        isDense: true,
        contentPadding: EdgeInsets.fromLTRB(3, 3, 3, 3),
      ),
      keyboardType: TextInputType.number,
      inputFormatters: <TextInputFormatter>[
        FilteringTextInputFormatter.digitsOnly,
        LengthLimitingTextInputFormatter(4),
        FilteringTextInputFormatter.allow(RegExp(r'[0-9]')),
      ],
      controller: controller,
    ).workaroundFreezeLinuxMint();
  }

  List<Widget> _supportedResolutionMenuButtons() => resolutions
      .map((e) => RdoMenuButton(
          value: '${e.width}x${e.height}',
          groupValue: _groupValue,
          onChanged: (String? value) => _onChanged(value),
          ffi: widget.ffi,
          child: Text('${e.width}x${e.height}')))
      .toList();

  Resolution? _getBestFitResolution() {
    if (_localResolution == null) {
      return null;
    }

    if (ffiModel.isVirtualDisplayResolution) {
      return _localResolution!;
    }

    for (final r in resolutions) {
      if (r.width == _localResolution!.width &&
          r.height == _localResolution!.height) {
        return r;
      }
    }

    return null;
  }

  bool _isRemoteResolutionFitLocal() {
    if (_localResolution == null) {
      return true;
    }
    final bestFitResolution = _getBestFitResolution();
    if (bestFitResolution == null) {
      return true;
    }
    return bestFitResolution.width == rect?.width.toInt() &&
        bestFitResolution.height == rect?.height.toInt();
  }
}

class _KeyboardMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  _KeyboardMenu({
    Key? key,
    required this.id,
    required this.ffi,
  }) : super(key: key);

  PeerInfo get pi => ffi.ffiModel.pi;

  @override
  Widget build(BuildContext context) {
    var ffiModel = Provider.of<FfiModel>(context);
    if (!ffiModel.keyboard) return Offstage();
    toolbarToggles() {
      final toggles = toolbarKeyboardToggles(ffi)
          .map((e) => CkbMenuButton(
              value: e.value,
              onChanged: e.onChanged,
              child: e.child,
              ffi: ffi) as Widget)
          .toList();
      if (toggles.isNotEmpty) {
        toggles.add(Divider());
      }
      return toggles;
    }

    return _IconSubmenuButton(
        tooltip: 'Keyboard Settings',
        svg: "assets/keyboard_mouse.svg",
        ffi: ffi,
        color: _ToolbarTheme.blueColor,
        hoverColor: _ToolbarTheme.hoverBlueColor,
        menuChildrenGetter: (_) => [
              keyboardMode(),
              localKeyboardType(),
              inputSource(),
              Divider(),
              viewMode(),
              if ([kPeerPlatformWindows, kPeerPlatformMacOS, kPeerPlatformLinux]
                  .contains(pi.platform))
                showMyCursor(),
              Divider(),
              ...toolbarToggles(),
              ...mouseSpeed(),
              ...mobileActions(),
            ]);
  }

  mouseSpeed() {
    final speedWidgets = [];
    final sessionId = ffi.sessionId;
    if (isDesktop) {
      if (ffi.ffiModel.keyboard) {
        final enabled = !ffi.ffiModel.viewOnly;
        final trackpad = MenuButton(
          child: Text(translate('Trackpad speed')).paddingOnly(left: 26.0),
          onPressed: enabled ? () => trackpadSpeedDialog(sessionId, ffi) : null,
          ffi: ffi,
        );
        speedWidgets.add(trackpad);
      }
    }
    return speedWidgets;
  }

  keyboardMode() {
    return futureBuilder(future: () async {
      return await bind.sessionGetKeyboardMode(sessionId: ffi.sessionId) ??
          kKeyLegacyMode;
    }(), hasData: (data) {
      final groupValue = data as String;
      List<InputModeMenu> modes = [
        InputModeMenu(key: kKeyLegacyMode, menu: 'Legacy mode'),
        InputModeMenu(key: kKeyMapMode, menu: 'Map mode'),
        InputModeMenu(key: kKeyTranslateMode, menu: 'Translate mode'),
      ];
      List<RdoMenuButton> list = [];
      final enabled = !ffi.ffiModel.viewOnly;
      onChanged(String? value) async {
        if (value == null) return;
        await bind.sessionSetKeyboardMode(
            sessionId: ffi.sessionId, value: value);
        await ffi.inputModel.updateKeyboardMode();
      }

      // If use flutter to grab keys, we can only use one mode.
      // Map mode and Legacy mode, at least one of them is supported.
      String? modeOnly;
      // Keep both map and legacy mode on web at the moment.
      // TODO: Remove legacy mode after web supports translate mode on web.
      if (isInputSourceFlutter && isDesktop) {
        if (bind.sessionIsKeyboardModeSupported(
            sessionId: ffi.sessionId, mode: kKeyMapMode)) {
          modeOnly = kKeyMapMode;
        } else if (bind.sessionIsKeyboardModeSupported(
            sessionId: ffi.sessionId, mode: kKeyLegacyMode)) {
          modeOnly = kKeyLegacyMode;
        }
      }

      for (InputModeMenu mode in modes) {
        if (modeOnly != null && mode.key != modeOnly) {
          continue;
        } else if (!bind.sessionIsKeyboardModeSupported(
            sessionId: ffi.sessionId, mode: mode.key)) {
          continue;
        }

        if (pi.isWayland) {
          // Legacy mode is hidden on desktop control side because dead keys
          // don't work properly on Wayland. When the control side is mobile,
          // Legacy mode is used automatically (mobile always sends Legacy events).
          if (mode.key == kKeyLegacyMode) {
            continue;
          }
          // Translate mode requires server >= 1.4.6.
          if (mode.key == kKeyTranslateMode &&
              versionCmp(pi.version, '1.4.6') < 0) {
            continue;
          }
        }

        var text = translate(mode.menu);
        if (mode.key == kKeyTranslateMode) {
          text = '$text beta';
        }
        list.add(RdoMenuButton<String>(
          child: Text(text),
          value: mode.key,
          groupValue: groupValue,
          onChanged: enabled ? onChanged : null,
          ffi: ffi,
        ));
      }
      return Column(children: list);
    });
  }

  localKeyboardType() {
    final localPlatform = getLocalPlatformForKBLayoutType(pi.platform);
    final visible = localPlatform != '';
    if (!visible) return Offstage();
    final enabled = !ffi.ffiModel.viewOnly;
    return Column(
      children: [
        Divider(),
        MenuButton(
          child: Text(
              '${translate('Local keyboard type')}: ${KBLayoutType.value}'),
          trailingIcon: const Icon(Icons.settings),
          ffi: ffi,
          onPressed: enabled
              ? () => showKBLayoutTypeChooser(localPlatform, ffi.dialogManager)
              : null,
        )
      ],
    );
  }

  inputSource() {
    final supportedInputSource = bind.mainSupportedInputSource();
    if (supportedInputSource.isEmpty) return Offstage();
    late final List<dynamic> supportedInputSourceList;
    try {
      supportedInputSourceList = jsonDecode(supportedInputSource);
    } catch (e) {
      debugPrint('Failed to decode $supportedInputSource, $e');
      return;
    }
    if (supportedInputSourceList.length < 2) return Offstage();
    final inputSource = stateGlobal.getInputSource();
    final enabled = !ffi.ffiModel.viewOnly;
    final children = <Widget>[Divider()];
    children.addAll(supportedInputSourceList.map((e) {
      final d = e as List<dynamic>;
      return RdoMenuButton<String>(
        child: Text(translate(d[1] as String)),
        value: d[0] as String,
        groupValue: inputSource,
        onChanged: enabled
            ? (v) async {
                if (v != null) {
                  await stateGlobal.setInputSource(ffi.sessionId, v);
                  await ffi.ffiModel.checkDesktopKeyboardMode();
                  await ffi.inputModel.updateKeyboardMode();
                }
              }
            : null,
        ffi: ffi,
      );
    }));
    return Column(children: children);
  }

  viewMode() {
    final ffiModel = ffi.ffiModel;
    final enabled = versionCmp(pi.version, '1.2.0') >= 0 && ffiModel.keyboard;
    return CkbMenuButton(
        value: ffiModel.viewOnly,
        onChanged: enabled
            ? (value) async {
                if (value == null) return;
                await bind.sessionToggleOption(
                    sessionId: ffi.sessionId, value: kOptionToggleViewOnly);
                final viewOnly = await bind.sessionGetToggleOption(
                    sessionId: ffi.sessionId, arg: kOptionToggleViewOnly);
                ffiModel.setViewOnly(id, viewOnly ?? value);
                final showMyCursor = await bind.sessionGetToggleOption(
                    sessionId: ffi.sessionId, arg: kOptionToggleShowMyCursor);
                ffiModel.setShowMyCursor(showMyCursor ?? value);
              }
            : null,
        ffi: ffi,
        child: Text(translate('View Mode')));
  }

  showMyCursor() {
    final ffiModel = ffi.ffiModel;
    return CkbMenuButton(
            value: ffiModel.showMyCursor,
            onChanged: (value) async {
              if (value == null) return;
              await bind.sessionToggleOption(
                  sessionId: ffi.sessionId, value: kOptionToggleShowMyCursor);
              final showMyCursor = await bind.sessionGetToggleOption(
                      sessionId: ffi.sessionId,
                      arg: kOptionToggleShowMyCursor) ??
                  value;
              ffiModel.setShowMyCursor(showMyCursor);

              // Also set view only if showMyCursor is enabled and viewOnly is not enabled.
              if (showMyCursor && !ffiModel.viewOnly) {
                await bind.sessionToggleOption(
                    sessionId: ffi.sessionId, value: kOptionToggleViewOnly);
                final viewOnly = await bind.sessionGetToggleOption(
                    sessionId: ffi.sessionId, arg: kOptionToggleViewOnly);
                ffiModel.setViewOnly(id, viewOnly ?? value);
              }
            },
            ffi: ffi,
            child: Text(translate('Show my cursor')))
        .paddingOnly(left: 26.0);
  }

  mobileActions() {
    if (pi.platform != kPeerPlatformAndroid) return [];
    final enabled = versionCmp(pi.version, '1.2.7') >= 0;
    if (!enabled) return [];
    return [
      Divider(),
      MenuButton(
          child: Text(translate('Back')),
          onPressed: () => ffi.inputModel.onMobileBack(),
          ffi: ffi),
      MenuButton(
          child: Text(translate('Home')),
          onPressed: () => ffi.inputModel.onMobileHome(),
          ffi: ffi),
      MenuButton(
          child: Text(translate('Apps')),
          onPressed: () => ffi.inputModel.onMobileApps(),
          ffi: ffi),
      MenuButton(
          child: Text(translate('Volume up')),
          onPressed: () => ffi.inputModel.onMobileVolumeUp(),
          ffi: ffi),
      MenuButton(
          child: Text(translate('Volume down')),
          onPressed: () => ffi.inputModel.onMobileVolumeDown(),
          ffi: ffi),
      MenuButton(
          child: Text(translate('Power')),
          onPressed: () => ffi.inputModel.onMobilePower(),
          ffi: ffi),
    ];
  }
}

class _ChatMenu extends StatefulWidget {
  final String id;
  final FFI ffi;
  _ChatMenu({
    Key? key,
    required this.id,
    required this.ffi,
  }) : super(key: key);

  @override
  State<_ChatMenu> createState() => _ChatMenuState();
}

class _ChatMenuState extends State<_ChatMenu> {
  // Using in StatelessWidget got `Looking up a deactivated widget's ancestor is unsafe`.
  final chatButtonKey = GlobalKey();

  @override
  Widget build(BuildContext context) {
    if (isWeb) {
      return buildTextChatButton();
    } else {
      return _IconSubmenuButton(
          tooltip: 'Chat',
          key: chatButtonKey,
          svg: 'assets/chat.svg',
          ffi: widget.ffi,
          color: _ToolbarTheme.blueColor,
          hoverColor: _ToolbarTheme.hoverBlueColor,
          menuChildrenGetter: (_) => [textChat(), voiceCall()]);
    }
  }

  buildTextChatButton() {
    return _IconMenuButton(
      assetName: 'assets/message_24dp_5F6368.svg',
      tooltip: 'Text chat',
      key: chatButtonKey,
      onPressed: _textChatOnPressed,
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
    );
  }

  textChat() {
    return MenuButton(
        child: Text(translate('Text chat')),
        ffi: widget.ffi,
        onPressed: _textChatOnPressed);
  }

  _textChatOnPressed() {
    RenderBox? renderBox =
        chatButtonKey.currentContext?.findRenderObject() as RenderBox?;
    Offset? initPos;
    if (renderBox != null) {
      final pos = renderBox.localToGlobal(Offset.zero);
      initPos = Offset(pos.dx, pos.dy + _ToolbarTheme.dividerHeight);
    }
    widget.ffi.chatModel
        .changeCurrentKey(MessageKey(widget.ffi.id, ChatModel.clientModeID));
    widget.ffi.chatModel.toggleChatOverlay(chatInitPos: initPos);
  }

  voiceCall() {
    return MenuButton(
      child: Text(translate('Voice call')),
      ffi: widget.ffi,
      onPressed: () =>
          bind.sessionRequestVoiceCall(sessionId: widget.ffi.sessionId),
    );
  }
}

class _VoiceCallMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  _VoiceCallMenu({
    Key? key,
    required this.id,
    required this.ffi,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    menuChildrenGetter(_IconSubmenuButtonState state) {
      final audioInput = AudioInput(
        builder: (devices, currentDevice, setDevice) {
          return Column(
            children: devices
                .map((d) => RdoMenuButton<String>(
                      child: Container(
                        child: Text(
                          d,
                          overflow: TextOverflow.ellipsis,
                        ),
                        constraints: BoxConstraints(maxWidth: 250),
                      ),
                      value: d,
                      groupValue: currentDevice,
                      onChanged: (v) {
                        if (v != null) setDevice(v);
                      },
                      ffi: ffi,
                    ))
                .toList(),
          );
        },
        isCm: false,
        isVoiceCall: true,
      );
      return [
        audioInput,
        Divider(),
        MenuButton(
          child: Text(translate('End call')),
          onPressed: () => bind.sessionCloseVoiceCall(sessionId: ffi.sessionId),
          ffi: ffi,
        ),
      ];
    }

    return Obx(
      () {
        switch (ffi.chatModel.voiceCallStatus.value) {
          case VoiceCallStatus.waitingForResponse:
            return buildCallWaiting(context);
          case VoiceCallStatus.connected:
            return _IconSubmenuButton(
              tooltip: 'Voice call',
              svg: 'assets/voice_call.svg',
              color: _ToolbarTheme.blueColor,
              hoverColor: _ToolbarTheme.hoverBlueColor,
              menuChildrenGetter: menuChildrenGetter,
              ffi: ffi,
            );
          default:
            return Offstage();
        }
      },
    );
  }

  Widget buildCallWaiting(BuildContext context) {
    return _IconMenuButton(
      assetName: "assets/call_wait.svg",
      tooltip: "Waiting",
      onPressed: () => bind.sessionCloseVoiceCall(sessionId: ffi.sessionId),
      color: _ToolbarTheme.redColor,
      hoverColor: _ToolbarTheme.hoverRedColor,
    );
  }
}

/// TBFDesk (P3): "Transfer file" -- opens a file-transfer window to this computer next
/// to the running session, with the session's connection token (toolbar.dart
/// connectWithSessionToken), exactly like the control-menu entry. Shown only while
/// nemoSessionFileTransferAllowed: FfiModel notifies on a permission change and on the
/// view-only toggle, so the button comes and goes live.
class _NemoTransferFileMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  const _NemoTransferFileMenu({Key? key, required this.id, required this.ffi})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    // Subscribe to FfiModel (the same instance as ffi.ffiModel, see RemotePage).
    Provider.of<FfiModel>(context);
    if (!nemoSessionFileTransferAllowed(ffi)) return Offstage();
    return _IconMenuButton(
      // file_transfer.svg fills its whole view box: centred and smaller, so it
      // matches the other toolbar icons.
      icon: SizedBox(
        width: _ToolbarTheme.buttonSize,
        height: _ToolbarTheme.buttonSize,
        child: Center(
          child: SvgPicture.asset(
            'assets/file_transfer.svg',
            width: 18,
            height: 18,
            colorFilter: ColorFilter.mode(Colors.white, BlendMode.srcIn),
          ),
        ),
      ),
      tooltip: 'Transfer file',
      onPressed: () =>
          connectWithSessionToken(context, id, ffi, isFileTransfer: true),
      color: _ToolbarTheme.blueColor,
      hoverColor: _ToolbarTheme.hoverBlueColor,
    );
  }
}

class _RecordMenu extends StatelessWidget {
  const _RecordMenu({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    var ffi = Provider.of<FfiModel>(context);
    var recordingModel = Provider.of<RecordingModel>(context);
    final visible =
        (recordingModel.start || ffi.permissions['recording'] != false);
    if (!visible) return Offstage();
    return _IconMenuButton(
      assetName: 'assets/rec.svg',
      tooltip: recordingModel.start
          ? 'Stop session recording'
          : 'Start session recording',
      onPressed: () => recordingModel.toggle(),
      color: recordingModel.start
          ? _ToolbarTheme.redColor
          : _ToolbarTheme.blueColor,
      hoverColor: recordingModel.start
          ? _ToolbarTheme.hoverRedColor
          : _ToolbarTheme.hoverBlueColor,
    );
  }
}

class _CloseMenu extends StatelessWidget {
  final String id;
  final FFI ffi;
  const _CloseMenu({Key? key, required this.id, required this.ffi})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return _IconMenuButton(
      assetName: 'assets/close.svg',
      tooltip: 'Close',
      onPressed: () async {
        if (await showConnEndAuditDialogCloseCanceled(ffi: ffi)) {
          return;
        }
        closeConnection(id: id);
      },
      color: _ToolbarTheme.redColor,
      hoverColor: _ToolbarTheme.hoverRedColor,
    );
  }
}

class _IconMenuButton extends StatefulWidget {
  final String? assetName;
  final Widget? icon;
  final String tooltip;
  final Color color;
  final Color hoverColor;
  final VoidCallback? onPressed;
  final double? hMargin;
  final double? vMargin;
  final bool topLevel;
  final double? width;
  const _IconMenuButton({
    Key? key,
    this.assetName,
    this.icon,
    required this.tooltip,
    required this.color,
    required this.hoverColor,
    required this.onPressed,
    this.hMargin,
    this.vMargin,
    this.topLevel = true,
    this.width,
  }) : super(key: key);

  @override
  State<_IconMenuButton> createState() => _IconMenuButtonState();
}

class _IconMenuButtonState extends State<_IconMenuButton> {
  bool hover = false;

  @override
  Widget build(BuildContext context) {
    assert(widget.assetName != null || widget.icon != null);
    final icon = widget.icon ??
        SvgPicture.asset(
          widget.assetName!,
          colorFilter: ColorFilter.mode(Colors.white, BlendMode.srcIn),
          width: _ToolbarTheme.buttonSize,
          height: _ToolbarTheme.buttonSize,
        );
    var button = SizedBox(
      width: widget.width ?? _ToolbarTheme.buttonSize,
      height: _ToolbarTheme.buttonSize,
      child: MenuItemButton(
          style: ButtonStyle(
              backgroundColor: MaterialStatePropertyAll(Colors.transparent),
              padding: MaterialStatePropertyAll(EdgeInsets.zero),
              overlayColor: MaterialStatePropertyAll(Colors.transparent)),
          onHover: (value) => setState(() {
                hover = value;
              }),
          onPressed: widget.onPressed,
          child: Tooltip(
            message: translate(widget.tooltip),
            child: Material(
                type: MaterialType.transparency,
                child: Ink(
                    decoration: BoxDecoration(
                      borderRadius:
                          BorderRadius.circular(_ToolbarTheme.iconRadius),
                      color: hover ? widget.hoverColor : widget.color,
                    ),
                    child: icon)),
          )),
    ).marginSymmetric(
        horizontal: widget.hMargin ?? _ToolbarTheme.buttonHMargin,
        vertical: widget.vMargin ?? _ToolbarTheme.buttonVMargin);
    button = Tooltip(
      // TBFDesk: translated like the inner one (R11).
      message: translate(widget.tooltip),
      child: button,
    );
    if (widget.topLevel) {
      return MenuBar(children: [button]);
    } else {
      return button;
    }
  }
}

class _IconSubmenuButton extends StatefulWidget {
  final String tooltip;
  final String? svg;
  final Widget? icon;
  final Color color;
  final Color hoverColor;
  final List<Widget> Function(_IconSubmenuButtonState state) menuChildrenGetter;
  final MenuStyle? menuStyle;
  final FFI? ffi;
  final double? width;

  _IconSubmenuButton({
    Key? key,
    this.svg,
    this.icon,
    required this.tooltip,
    required this.color,
    required this.hoverColor,
    required this.menuChildrenGetter,
    this.ffi,
    this.menuStyle,
    this.width,
  }) : super(key: key);

  @override
  State<_IconSubmenuButton> createState() => _IconSubmenuButtonState();
}

class _IconSubmenuButtonState extends State<_IconSubmenuButton> {
  bool hover = false;

  @override // discard @protected
  void setState(VoidCallback fn) {
    super.setState(fn);
  }

  @override
  Widget build(BuildContext context) {
    assert(widget.svg != null || widget.icon != null);
    final icon = widget.icon ??
        SvgPicture.asset(
          widget.svg!,
          colorFilter: ColorFilter.mode(Colors.white, BlendMode.srcIn),
          width: _ToolbarTheme.buttonSize,
          height: _ToolbarTheme.buttonSize,
        );
    final button = SizedBox(
        width: widget.width ?? _ToolbarTheme.buttonSize,
        height: _ToolbarTheme.buttonSize,
        child: SubmenuButton(
            menuStyle:
                widget.menuStyle ?? _ToolbarTheme.defaultMenuStyle(context),
            style: _ToolbarTheme.defaultMenuButtonStyle,
            onHover: (value) => setState(() {
                  hover = value;
                }),
            child: Tooltip(
                message: translate(widget.tooltip),
                child: Material(
                    type: MaterialType.transparency,
                    child: Ink(
                        decoration: BoxDecoration(
                          borderRadius:
                              BorderRadius.circular(_ToolbarTheme.iconRadius),
                          color: hover ? widget.hoverColor : widget.color,
                        ),
                        child: icon))),
            menuChildren: widget
                .menuChildrenGetter(this)
                .map((e) => _buildPointerTrackWidget(e, widget.ffi))
                .toList()));
    return MenuBar(children: [
      button.marginSymmetric(
          horizontal: _ToolbarTheme.buttonHMargin,
          vertical: _ToolbarTheme.buttonVMargin)
    ]);
  }
}

class _SubmenuButton extends StatelessWidget {
  final List<Widget> menuChildren;
  final Widget? child;
  final FFI ffi;
  const _SubmenuButton({
    Key? key,
    required this.menuChildren,
    required this.child,
    required this.ffi,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    return SubmenuButton(
      key: key,
      child: child,
      menuChildren:
          menuChildren.map((e) => _buildPointerTrackWidget(e, ffi)).toList(),
      menuStyle: _ToolbarTheme.defaultMenuStyle(context),
    );
  }
}

class MenuButton extends StatelessWidget {
  final VoidCallback? onPressed;
  final Widget? trailingIcon;
  final Widget? child;
  final FFI? ffi;
  MenuButton(
      {Key? key,
      this.onPressed,
      this.trailingIcon,
      required this.child,
      this.ffi})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return MenuItemButton(
        key: key,
        onPressed: onPressed != null
            ? () {
                if (ffi != null) {
                  _menuDismissCallback(ffi!);
                }
                onPressed?.call();
              }
            : null,
        trailingIcon: trailingIcon,
        child: child);
  }
}

class CkbMenuButton extends StatelessWidget {
  final bool? value;
  final ValueChanged<bool?>? onChanged;
  final Widget? child;
  final FFI? ffi;
  const CkbMenuButton(
      {Key? key,
      required this.value,
      required this.onChanged,
      required this.child,
      this.ffi})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return CheckboxMenuButton(
      key: key,
      value: value,
      child: child,
      onChanged: onChanged != null
          ? (bool? value) {
              if (ffi != null) {
                _menuDismissCallback(ffi!);
              }
              onChanged?.call(value);
            }
          : null,
    );
  }
}

class RdoMenuButton<T> extends StatelessWidget {
  final T value;
  final T? groupValue;
  final ValueChanged<T?>? onChanged;
  final Widget? child;
  final FFI? ffi;
  // When true, submenu will be dismissed on activate; when false, it stays open.
  final bool closeOnActivate;
  const RdoMenuButton({
    Key? key,
    required this.value,
    required this.groupValue,
    required this.child,
    this.ffi,
    this.onChanged,
    this.closeOnActivate = true,
  }) : super(key: key);

  @override
  Widget build(BuildContext context) {
    return RadioMenuButton(
      value: value,
      groupValue: groupValue,
      child: child,
      closeOnActivate: closeOnActivate,
      onChanged: onChanged != null
          ? (T? value) {
              if (ffi != null && closeOnActivate) {
                _menuDismissCallback(ffi!);
              }
              onChanged?.call(value);
            }
          : null,
    );
  }
}

class _DraggableShowHide extends StatefulWidget {
  final String id;
  final SessionID sessionId;
  final RxDouble fractionX;
  final RxBool dragging;
  final ToolbarState toolbarState;
  final BorderRadius borderRadius;

  final Function(bool) setFullscreen;
  final Function() setMinimize;

  const _DraggableShowHide({
    Key? key,
    required this.id,
    required this.sessionId,
    required this.fractionX,
    required this.dragging,
    required this.toolbarState,
    required this.setFullscreen,
    required this.setMinimize,
    required this.borderRadius,
  }) : super(key: key);

  @override
  State<_DraggableShowHide> createState() => _DraggableShowHideState();
}

class _DraggableShowHideState extends State<_DraggableShowHide> {
  Offset position = Offset.zero;
  Size size = Size.zero;
  double left = 0.0;
  double right = 1.0;

  RxBool get collapse => widget.toolbarState.collapse;

  @override
  initState() {
    super.initState();

    final confLeft = double.tryParse(
        bind.mainGetLocalOption(key: kOptionRemoteMenubarDragLeft));
    if (confLeft == null) {
      bind.mainSetLocalOption(
          key: kOptionRemoteMenubarDragLeft, value: left.toString());
    } else {
      left = confLeft;
    }
    final confRight = double.tryParse(
        bind.mainGetLocalOption(key: kOptionRemoteMenubarDragRight));
    if (confRight == null) {
      bind.mainSetLocalOption(
          key: kOptionRemoteMenubarDragRight, value: right.toString());
    } else {
      right = confRight;
    }
  }

  Widget _buildDraggable(BuildContext context) {
    return Draggable(
      axis: Axis.horizontal,
      child: Icon(
        Icons.drag_indicator,
        size: 20,
        color: MyTheme.color(context).drag_indicator,
      ),
      feedback: widget,
      onDragStarted: (() {
        final RenderObject? renderObj = context.findRenderObject();
        if (renderObj != null) {
          final RenderBox renderBox = renderObj as RenderBox;
          size = renderBox.size;
          position = renderBox.localToGlobal(Offset.zero);
        }
        widget.dragging.value = true;
      }),
      onDragEnd: (details) {
        final mediaSize = MediaQueryData.fromView(View.of(context)).size;
        widget.fractionX.value +=
            (details.offset.dx - position.dx) / (mediaSize.width - size.width);
        if (widget.fractionX.value < left) {
          widget.fractionX.value = left;
        }
        if (widget.fractionX.value > right) {
          widget.fractionX.value = right;
        }
        bind.sessionPeerOption(
          sessionId: widget.sessionId,
          name: 'remote-menubar-drag-x',
          value: widget.fractionX.value.toString(),
        );
        widget.dragging.value = false;
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final ButtonStyle buttonStyle = ButtonStyle(
      minimumSize: MaterialStateProperty.all(const Size(0, 0)),
      padding: MaterialStateProperty.all(EdgeInsets.zero),
    );
    final isFullscreen = stateGlobal.fullscreen;
    const double iconSize = 20;

    buttonWrapper(VoidCallback? onPressed, Widget child,
        {Color hoverColor = _ToolbarTheme.blueColor}) {
      final bgColor = buttonStyle.backgroundColor?.resolve({});
      return TextButton(
        onPressed: onPressed,
        child: child,
        style: buttonStyle.copyWith(
          backgroundColor: MaterialStateProperty.resolveWith((states) {
            if (states.contains(MaterialState.hovered)) {
              return (bgColor ?? hoverColor).withOpacity(0.15);
            }
            return bgColor;
          }),
        ),
      );
    }

    final child = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        _buildDraggable(context),
        Obx(() => buttonWrapper(
              () {
                widget.setFullscreen(!isFullscreen.value);
              },
              Tooltip(
                message: translate(
                    isFullscreen.isTrue ? 'Exit Fullscreen' : 'Fullscreen'),
                child: Icon(
                  isFullscreen.isTrue
                      ? Icons.fullscreen_exit
                      : Icons.fullscreen,
                  size: iconSize,
                ),
              ),
            )),
        if (!isMacOS && !isWebDesktop)
          Obx(() => Offstage(
                offstage: isFullscreen.isFalse,
                child: buttonWrapper(
                  widget.setMinimize,
                  Tooltip(
                    message: translate('Minimize'),
                    child: Icon(
                      Icons.remove,
                      size: iconSize,
                    ),
                  ),
                ),
              )),
        buttonWrapper(
          () => setState(() {
            widget.toolbarState.switchCollapse(widget.sessionId);
          }),
          Obx((() => Tooltip(
                message: translate(
                    collapse.isFalse ? 'Hide Toolbar' : 'Show Toolbar'),
                child: Icon(
                  collapse.isFalse ? Icons.expand_less : Icons.expand_more,
                  size: iconSize,
                ),
              ))),
        ),
        if (isWebDesktop)
          Obx(() {
            if (collapse.isFalse) {
              return Offstage();
            } else {
              return buttonWrapper(
                () => closeConnection(id: widget.id),
                Tooltip(
                  message: translate('Close'),
                  child: Icon(
                    Icons.close,
                    size: iconSize,
                    color: _ToolbarTheme.redColor,
                  ),
                ),
                hoverColor: _ToolbarTheme.redColor,
              ).paddingOnly(left: iconSize / 2);
            }
          })
      ],
    );
    return TextButtonTheme(
      data: TextButtonThemeData(style: buttonStyle),
      child: Container(
        decoration: BoxDecoration(
          color: Theme.of(context)
              .menuBarTheme
              .style
              ?.backgroundColor
              ?.resolve(MaterialState.values.toSet()),
          border: Border.all(
            color: _ToolbarTheme.borderColor(context),
            width: 1,
          ),
          borderRadius: widget.borderRadius,
        ),
        child: SizedBox(
          height: 20,
          child: child,
        ),
      ),
    );
  }
}

class InputModeMenu {
  final String key;
  final String menu;

  InputModeMenu({required this.key, required this.menu});
}

_menuDismissCallback(FFI ffi) => ffi.inputModel.refreshMousePos();

Widget _buildPointerTrackWidget(Widget child, FFI? ffi) {
  return Listener(
    onPointerHover: (PointerHoverEvent e) => {
      if (ffi != null) {ffi.inputModel.lastMousePos = e.position}
    },
    child: MouseRegion(
      child: child,
    ),
  );
}

class EdgeThicknessControl extends StatelessWidget {
  final double value;
  final ValueChanged<double>? onChanged;
  final ColorScheme? colorScheme;

  const EdgeThicknessControl({
    Key? key,
    required this.value,
    this.onChanged,
    this.colorScheme,
  }) : super(key: key);

  static const double kMin = 20;
  static const double kMax = 150;

  @override
  Widget build(BuildContext context) {
    final colorScheme = this.colorScheme ?? Theme.of(context).colorScheme;

    final slider = SliderTheme(
      data: SliderTheme.of(context).copyWith(
        activeTrackColor: colorScheme.primary,
        thumbColor: colorScheme.primary,
        overlayColor: colorScheme.primary.withOpacity(0.1),
        showValueIndicator: ShowValueIndicator.never,
        thumbShape: _RectValueThumbShape(
          min: EdgeThicknessControl.kMin,
          max: EdgeThicknessControl.kMax,
          width: 52,
          height: 24,
          radius: 4,
          unit: 'px',
        ),
      ),
      child: Semantics(
        value: value.toInt().toString(),
        child: Slider(
          value: value,
          min: EdgeThicknessControl.kMin,
          max: EdgeThicknessControl.kMax,
          divisions:
              (EdgeThicknessControl.kMax - EdgeThicknessControl.kMin).round(),
          semanticFormatterCallback: (double newValue) =>
              "${newValue.round()}px",
          onChanged: onChanged,
        ),
      ),
    );

    return slider;
  }
}

// TBFDesk: Direct / Relay badge (R6), as in the Sciter header (header.tis
// #conn-type, header.css): green "Direct", orange "Relay", the full
// connection text as tooltip. Hidden until the connection type is known.
class _NemoConnTypeBadge extends StatelessWidget {
  final String id;
  const _NemoConnTypeBadge({Key? key, required this.id}) : super(key: key);

  static const Color _directColor = Color(0xFF2E9E5B);
  static const Color _relayColor = Color(0xFFD98324);

  @override
  Widget build(BuildContext context) {
    if (!Get.isRegistered<ConnectionType>(tag: ConnectionTypeState.tag(id))) {
      return Offstage();
    }
    final connectionType = ConnectionTypeState.find(id);
    return Obx(() {
      if (!connectionType.isValid()) return Offstage();
      final secure = connectionType.secure.value == ConnectionType.strSecure;
      final direct = connectionType.direct.value == ConnectionType.strDirect;
      return Tooltip(
        message:
            getConnectionText(secure, direct, connectionType.stream_type.value),
        child: Container(
          height: _ToolbarTheme.buttonSize - 8,
          alignment: Alignment.center,
          padding: const EdgeInsets.symmetric(horizontal: 8),
          decoration: BoxDecoration(
            color: direct ? _directColor : _relayColor,
            borderRadius: BorderRadius.circular(4),
          ),
          child: Text(
            translate(direct ? 'Direct' : 'Relay'),
            style: const TextStyle(
              color: Colors.white,
              fontSize: 13,
              fontWeight: FontWeight.bold,
            ),
          ),
        ),
      ).marginSymmetric(
          horizontal: _ToolbarTheme.buttonHMargin + 1,
          vertical: _ToolbarTheme.buttonVMargin);
    });
  }
}

// TBFDesk: display modes of a remote session window (R4), ported from the
// Sciter UI (remote.tis display_mode / setDisplayMode, header.tis
// renderDisplayModes):
//   single   one remote display in this window (upstream behaviour)
//   all      the picked displays together in this window (upstream "all
//            displays" view, restricted to the display picker's subset)
//   span     this window stretched across all local monitors; the picked
//            displays, left to right, each fitted into its own local monitor,
//            left to right (as "all" when the counts differ)
//   windows  one window per picked display, each full screen on its own
//            local monitor, left to right (upstream monitor windows); closing
//            one of them returns to "all"
// Mode and picked displays are kept per peer in the peer options
// nemo-display-mode / nemo-displays-shown, the names the Sciter UI uses, so a
// saved choice survives the switch. The saved mode is restored 1.2 s after
// the first peer info of a new session (remote_page.dart).
//
// One instance per session window (each Flutter window is its own isolate).
class NemoDisplayMode {
  static const String single = 'single';
  static const String all = 'all';
  static const String span = 'span';
  static const String windows = 'windows';

  static final Map<String, NemoDisplayMode> _byPeer = {};

  static NemoDisplayMode of(FFI ffi) {
    final cur = _byPeer[ffi.id];
    if (cur != null && identical(cur.ffi, ffi)) return cur;
    final created = NemoDisplayMode._(ffi);
    _byPeer[ffi.id] = created;
    return created;
  }

  static NemoDisplayMode? find(FFI ffi) {
    final cur = _byPeer[ffi.id];
    return (cur != null && identical(cur.ffi, ffi)) ? cur : null;
  }

  static NemoDisplayMode? findByPeerId(String peerId) => _byPeer[peerId];

  // TBFDesk 1.4.28: window event, display window -> the session window that
  // opened it: {'id': peer id, 'action': 'all'} (Sciter remote.rs main_action
  // -> remote.tis nemoDisplayWindowAction). Handled in remote_tab_page.dart;
  // returns true when that window was in "windows" and took it.
  static const String kWindowEventDisplayWindowAction =
      'tbf_display_window_action';

  // TBFDesk 1.4.28: "all displays in one window", from a display window.
  static Future<bool> sendAllToOpener(FFI ffi, int opener) async {
    try {
      final res = await DesktopMultiWindow.invokeMethod(
          opener,
          kWindowEventDisplayWindowAction,
          jsonEncode({'id': ffi.id, 'action': 'all'}));
      return res == true;
    } catch (e) {
      debugPrint('nemo display window: "all" not delivered to $opener: $e');
      return false;
    }
  }

  static void remove(FFI ffi) {
    final cur = _byPeer[ffi.id];
    if (cur == null || !identical(cur.ffi, ffi)) return;
    _byPeer.remove(ffi.id);
    cur._topoTimer?.cancel();
    cur._fitWorker?.dispose();
    // TBFDesk 1.4.28: the session window's session went away (tab closed,
    // Disconnect, connection ended) in "windows": close its display windows
    // too, as Sciter does (remote.rs SciterSession::detached ->
    // close_all_display_windows). They would otherwise keep streaming and
    // controlling the remote on the other monitors. Unregistered first, so
    // their close reports find no mode to switch back to "all".
    if (cur.mode.value == windows) cur.closeDisplayWindowsNow();
    // TBFDesk: the session went away while spanning: give the window its tab
    // bar (only the UI was "full screen", see _enterSpan) and its placement
    // back, before the closing window saves its position.
    if (cur._spanChromeHidden || cur.mode.value == span) {
      cur._restorePlacement(toMonitor: false);
    }
  }

  final FFI ffi;
  late final RxString mode;
  final RxInt monitorCount = 1.obs;
  final RxString shownRaw = ''.obs;
  bool _restoreStarted = false;
  bool _busy = false;
  // Displays this window opened a window for, in "windows" mode.
  List<int> _openedDisplayWindows = [];
  // TBFDesk 1.4.28: the session is closing (closeDisplayWindowsNow ran).
  bool _closing = false;
  // Window placement to return to after "span" / "windows".
  bool _placementSaved = false;
  Rect? _savedFrame;
  bool _savedFullscreen = false;
  bool _savedMaximized = false;
  // "span" hid the tab bar and window border (UI-only full screen).
  bool _spanChromeHidden = false;
  // TBFDesk 1.4.28: the window frame the span layout was made for.
  Rect? _spanFrame;
  // TBFDesk 1.4.28: forced fit follows the mode (see the constructor).
  Worker? _fitWorker;
  // TBFDesk 1.4.28: the display shown before all / span, to return to on
  // single (Sciter keeps pi.current_display through them, remote.tis
  // exitViewAll -> switch_display(pi.current_display)).
  int? _lastSingle;
  // Monitor / display hot-plug watch (see _checkTopology).
  Timer? _topoTimer;
  String _topoSig = '';

  NemoDisplayMode._(this.ffi) {
    mode =
        (ffi.ffiModel.pi.currentDisplay == kAllDisplayValue ? all : single).obs;
    // TBFDesk 1.4.28: all / span / windows always fit the shown displays into
    // the window, whatever the view style (Sciter remote.tis layoutViewAll /
    // fitInto never read it); single follows the view style. Driven by the
    // mode itself, so every way into or out of a mode counts.
    ffi.ffiModel.nemoSetForceFit(mode.value != single);
    _fitWorker = ever<String>(
        mode, (m) => ffi.ffiModel.nemoSetForceFit(m != single));
    _loadShown();
    refreshMonitors();
  }

  PeerInfo get pi => ffi.ffiModel.pi;
  SessionID get sessionId => ffi.sessionId;
  int get windowId => stateGlobal.windowId;
  bool get supported => pi.isSupportMultiDisplay && pi.displays.length > 1;
  bool get multiMonitor => monitorCount.value > 1;

  Future<void> _loadShown() async {
    shownRaw.value = await bind.sessionGetOption(
            sessionId: sessionId, arg: kNemoOptionDisplaysShown) ??
        '';
  }

  // The local monitors, left to right (then top to bottom).
  Future<List<Rect>> refreshMonitors() async {
    var list = <Rect>[];
    try {
      list = await getScreenRectList();
    } catch (e) {
      debugPrint('nemo display mode: failed to list monitors: $e');
    }
    list.sort((a, b) =>
        a.left != b.left ? a.left.compareTo(b.left) : a.top.compareTo(b.top));
    monitorCount.value = list.isEmpty ? 1 : list.length;
    return list;
  }

  // The picked displays, sorted; empty / invalid / stale -> all of them.
  List<int> selectedDisplays() {
    final n = pi.displays.length;
    final sel = <int>[];
    for (final part in shownRaw.value.split(',')) {
      final i = int.tryParse(part.trim());
      if (i != null && i >= 0 && i < n && !sel.contains(i)) sel.add(i);
    }
    if (sel.isEmpty) return List<int>.generate(n, (i) => i);
    sel.sort();
    return sel;
  }

  // Remote displays in left-to-right order, so the left remote screen lands
  // on the left local monitor whatever order the peer numbered them in.
  List<int> _leftToRight(List<int> idx) {
    final list = List<int>.from(idx);
    list.sort((a, b) {
      final da = pi.displays[a];
      final db = pi.displays[b];
      return da.x != db.x ? da.x.compareTo(db.x) : da.y.compareTo(db.y);
    });
    return list;
  }

  // Tick / untick one display. The last one cannot be unticked.
  Future<void> toggleDisplay(int i) async {
    final n = pi.displays.length;
    final next = selectedDisplays();
    if (next.contains(i)) {
      if (next.length <= 1) return;
      next.remove(i);
    } else {
      next.add(i);
      next.sort();
    }
    await _setShown(next.length == n ? '' : next.join(','));
  }

  Future<void> selectAll() => _setShown('');

  // TBFDesk 1.4.28: the toolbar's "all monitors" chip, "Show all displays"
  // (Sciter header.tis #pick-all -> selectAllDisplays: every display picked,
  // the current multi mode re-applied). In all / span a picked subset is
  // widened in that mode; from single / windows (and span with every display
  // picked, as before) it is the "all" mode, one window, with every display.
  // Ends with the chip lit (_MonitorMenu._nemoIsShown). Awaited in turn:
  // setMode is skipped while _busy, and _setShown then only stores the pick.
  Future<void> showAllDisplays() async {
    final m = mode.value;
    final full = selectedDisplays().length >= pi.displays.length;
    if ((m == all || m == span) && !full) {
      await selectAll();
      return;
    }
    // "all" first, then widen: widening in "windows" would re-open windows.
    if (m != all) await setMode(all);
    if (mode.value != all) return; // busy, or not applied
    if (selectedDisplays().length < pi.displays.length) await selectAll();
  }

  Future<void> _setShown(String raw) async {
    shownRaw.value = raw;
    await bind.sessionPeerOption(
        sessionId: sessionId, name: kNemoOptionDisplaysShown, value: raw);
    // Re-run the current multi-display mode with the new selection.
    if (_busy) return;
    _busy = true;
    try {
      final m = mode.value;
      if (m == all || m == span) {
        await _applyAll();
        // A different number of displays may now match the monitors.
        if (m == span) await _updateSpanLayout(await refreshMonitors());
      } else if (m == windows) {
        mode.value = single;
        await _leave(windows);
        await _setMode(windows, false, null);
      }
    } finally {
      _busy = false;
    }
  }

  Future<void> setMode(String m, {bool persist = true, int? display}) async {
    if (_busy) return;
    _busy = true;
    try {
      await _setMode(m, persist, display);
    } finally {
      _busy = false;
    }
  }

  Future<void> _setMode(String m, bool persist, int? display) async {
    if (m != single && !supported) return;
    if (m == mode.value) {
      if (m == single && display != null && display != pi.currentDisplay) {
        _showSingle(display);
      }
      return;
    }
    final mons = await refreshMonitors();
    if ((m == span || m == windows) && mons.length < 2) {
      debugPrint('display mode $m: only ${mons.length} monitor(s) -- not applied');
      return;
    }
    final prev = mode.value;
    // TBFDesk 1.4.28: remember the display on screen ("windows" shows the
    // leftmost one here, as Sciter's pi.current_display = first).
    final cur = pi.currentDisplay;
    if (cur >= 0 && cur < pi.displays.length) _lastSingle = cur;
    // Set first: the display windows closed by _leave() report back, and that
    // must not be taken as the user closing one (Sciter does the same).
    mode.value = m;
    await _leave(prev);
    var ok = true;
    if (m == single) {
      _showSingle(display ?? _singleDisplay());
    } else if (m == all) {
      await _applyAll();
    } else if (m == span) {
      ok = await _enterSpan(mons);
    } else if (m == windows) {
      ok = await _enterWindows(mons);
    }
    // Same log line as the Sciter UI (remote.tis), read by the lab's display-mode tests.
    debugPrint('display mode $m: ${mons.length} monitors, displays '
        '${selectedDisplays()}${ok ? '' : ' -- NOT applied, back to single'}');
    if (!ok) {
      mode.value = single;
      await _restorePlacement();
      _showSingle(_singleDisplay());
    }
    if (persist && ok) {
      await bind.sessionPeerOption(
          sessionId: sessionId,
          name: kNemoOptionDisplayMode,
          value: m == single ? '' : m);
    }
  }

  int _singleDisplay() {
    final cur = pi.currentDisplay;
    if (cur >= 0 && cur < pi.displays.length) return cur;
    // TBFDesk 1.4.28: back from all / span: the display viewed before.
    final last = _lastSingle;
    if (last != null && last >= 0 && last < pi.displays.length) return last;
    final sel = _leftToRight(selectedDisplays());
    return sel.isNotEmpty ? sel[0] : 0;
  }

  Future<void> _leave(String prev) async {
    pi.nemoShownDisplays = null;
    if (prev == span) ffi.ffiModel.nemoSetSpan(null);
    if (prev == windows) await _closeDisplayWindows();
    if (prev == span || prev == windows) await _restorePlacement();
  }

  void _showSingle(int display) {
    pi.nemoShownDisplays = null;
    openMonitorInTheSameTab(display, ffi, pi);
  }

  // The picked displays in this window: stream only those and lay out only
  // those (FfiModel.nemoSetShownDisplays / PeerInfo.getCurDisplayIndices).
  // TBFDesk 1.4.28: a strict subset is packed side by side, left to right,
  // like Sciter remote.tis shownLayout (FfiModel.nemoSpanTiles draws it and
  // maps the pointer per tile); with every display picked they keep their
  // real positions.
  Future<void> _applyAll() async {
    final sel = selectedDisplays();
    final subset = sel.length == pi.displays.length ? null : sel;
    bind.sessionSwitchDisplay(
      isDesktop: isDesktop,
      sessionId: sessionId,
      value: Int32List.fromList(sel),
    );
    if (pi.currentDisplay == kAllDisplayValue) {
      await ffi.ffiModel.nemoSetShownDisplays(subset);
    } else {
      pi.nemoShownDisplays = subset;
      ffi.ffiModel.switchToNewDisplay(kAllDisplayValue, sessionId, ffi.id);
    }
  }

  Future<void> _savePlacement() async {
    if (_placementSaved) return; // keep the ORIGINAL placement across hops
    final wc = WindowController.fromWindowId(windowId);
    _savedFullscreen = stateGlobal.fullscreen.isTrue;
    _savedMaximized = !_savedFullscreen && await wc.isMaximized();
    // TBFDesk 1.4.28: the frame in full screen too: it says which monitor
    // (Sciter remote.tis saveWindowPlacement keeps the rect in any state).
    _savedFrame = await wc.getFrame();
    _placementSaved = true;
  }

  // [toMonitor]: full screen goes back onto the monitor it was on (off for a
  // closing window, see remove()).
  Future<void> _restorePlacement({bool toMonitor = true}) async {
    if (_spanChromeHidden) {
      _spanChromeHidden = false;
      stateGlobal.setFullscreen(false, procWnd: false);
    }
    if (!_placementSaved) return;
    _placementSaved = false;
    final wc = WindowController.fromWindowId(windowId);
    if (stateGlobal.fullscreen.isTrue && !_savedFullscreen) {
      stateGlobal.setFullscreen(false);
      await Future.delayed(const Duration(milliseconds: 300));
    }
    if (_savedFullscreen) {
      // TBFDesk 1.4.28: onto the monitor it was full screen on, then full
      // screen (Sciter restoreWindowPlacement: view.move, then FULL_SCREEN;
      // like common.dart tryMoveToScreenAndSetFullscreen, but awaited, so the
      // next mode does not start before it lands). Without the move the window
      // manager picks the monitor: after span the leftmost/primary one.
      final f = _savedFrame;
      if (toMonitor &&
          stateGlobal.fullscreen.isFalse &&
          f != null &&
          f.width > 0 &&
          f.height > 0) {
        // "windows" left this window maximized: a move would be ignored.
        if (await wc.isMaximized()) await wc.unmaximize();
        await wc.setFrame(Rect.fromLTWH(f.left + f.width * 0.1,
            f.top + f.height * 0.1, f.width * 0.8, f.height * 0.8));
        await Future.delayed(const Duration(milliseconds: 300));
      }
      stateGlobal.setFullscreen(true);
    } else if (_savedMaximized) {
      await wc.maximize();
    } else if (_savedFrame != null) {
      await wc.setFrame(_savedFrame!);
    }
  }

  // Move + resize, then put the window back if the window manager moved it:
  // a frame larger than one monitor is not always honoured for the position
  // (Sciter remote.tis placeWindowAt, found in the lab on openbox).
  Future<void> _placeWindow(Rect frame) async {
    final wc = WindowController.fromWindowId(windowId);
    if (await wc.isMaximized()) await wc.unmaximize();
    await wc.setFrame(frame);
    for (final ms in [250, 400]) {
      await Future.delayed(Duration(milliseconds: ms));
      if (mode.value != span) return;
      final cur = await wc.getFrame();
      // TBFDesk: the size too -- on Windows a DPI change of the window
      // (WM_DPICHANGED) resizes it to the suggested rect.
      if ((cur.left - frame.left).abs() <= 1 &&
          (cur.top - frame.top).abs() <= 1 &&
          (cur.width - frame.width).abs() <= 1 &&
          (cur.height - frame.height).abs() <= 1) {
        return;
      }
      debugPrint('nemo span: window at $cur instead of $frame, moving back');
      await wc.setFrame(frame);
    }
  }

  // TBFDesk: "span": one window covering every local monitor (Sciter
  // remote.tis enterSpan / layoutViewAll). The picked displays, left to right
  // by their remote position, go onto the local monitors, left to right; each
  // is fitted into its own monitor, aspect kept and letterboxed
  // (FfiModel.nemoSpanTiles draws them, InputModel maps the pointer through
  // the tile it is over). With a different number of displays than monitors
  // the "all" layout is spread across the whole span instead (Sciter's
  // fallback; TBFDesk 1.4.28: a strict subset packed, see _applyAll). Like
  // Sciter's hidden header, the tab bar and window border are hidden while
  // spanning -- UI-only full screen, the OS window stays a plain
  // window -- and the toolbar sits on the leftmost monitor (header.tis).
  Future<bool> _enterSpan(List<Rect> mons) async {
    if (mons.length < 2) return false;
    await _savePlacement();
    var bbox = mons[0];
    for (final m in mons.skip(1)) {
      bbox = bbox.expandToInclude(m);
    }
    if (stateGlobal.fullscreen.isTrue) {
      stateGlobal.setFullscreen(false);
      await Future.delayed(const Duration(milliseconds: 300));
    }
    await _applyAll();
    stateGlobal.setFullscreen(true, procWnd: false);
    _spanChromeHidden = true;
    await _placeWindow(bbox);
    if (mode.value != span) return true;
    await _updateSpanLayout(mons);
    _recheckSpanLayout(mons);
    return true;
  }

  // Where each local monitor is relative to the window as it actually landed
  // (not where it was asked to go: if the window manager would not place it,
  // the tiles still line up with the real monitors).
  Future<void> _updateSpanLayout(List<Rect> mons) async {
    if (mons.isEmpty) {
      ffi.ffiModel.nemoSetSpan(null);
      return;
    }
    Rect frame;
    try {
      frame = await WindowController.fromWindowId(windowId).getFrame();
    } catch (e) {
      debugPrint('nemo span: failed to read the window frame: $e');
      frame = mons[0];
      for (final m in mons.skip(1)) {
        frame = frame.expandToInclude(m);
      }
    }
    if (mode.value != span) return;
    _spanFrame = frame;
    // TBFDesk 1.4.28: only the part of each monitor the window covers. X11 +
    // top panel (GNOME/XWayland) keeps the window below the panel, so the
    // monitor's top edge -- and the toolbar anchored to it -- lay above the
    // window (lab: no toolbar in span). Native Wayland reports the frame at 0,0.
    final win = Rect.fromLTWH(0, 0, frame.width, frame.height);
    Rect rel(Rect m) {
      final r = m.shift(Offset(-frame.left, -frame.top)).intersect(win);
      return (r.width > 0 && r.height > 0) ? r : Rect.zero;
    }

    final order = _leftToRight(selectedDisplays());
    final monitors = <int, Rect>{};
    if (order.length == mons.length) {
      for (var k = 0; k < order.length; k++) {
        monitors[order[k]] = rel(mons[k]);
      }
    }
    final first = rel(mons[0]);
    ffi.ffiModel.nemoSetSpan(
        NemoSpanLayout(
            monitors: monitors,
            firstMonitor: first.isEmpty ? win : first,
            all: [for (final m in mons) rel(m)]));
    debugPrint('nemo span: ${mons.length} monitors $mons, window $frame, '
        '${monitors.isNotEmpty ? '1:1 mapping $monitors' : 'proportional'}');
  }

  // TBFDesk 1.4.28: the window manager may settle the span window (keep it
  // out of a panel, shrink it) after the frame was read: read it once more
  // and lay out again if it moved.
  Future<void> _recheckSpanLayout(List<Rect> mons) async {
    await Future.delayed(const Duration(milliseconds: 1000));
    if (mode.value != span || ffi.closed) return;
    try {
      final f = await WindowController.fromWindowId(windowId).getFrame();
      if (f == _spanFrame) return;
    } catch (_) {
      return;
    }
    await _updateSpanLayout(mons);
  }

  // "windows": this window shows the leftmost picked display, MAXIMIZED on the
  // leftmost monitor; every other picked display gets a window of its own,
  // maximized on the next monitor (more displays than monitors: the extras share
  // the last one). Maximized, not full screen: the local taskbar stays visible
  // and every window keeps its title bar. Same connection, upstream's monitor windows.
  Future<bool> _enterWindows(List<Rect> mons) async {
    if (mons.length < 2) return false;
    final order = _leftToRight(selectedDisplays());
    if (order.length < 2) return false;
    await _savePlacement();
    _showSingle(order[0]);
    if (stateGlobal.fullscreen.isTrue) {
      stateGlobal.setFullscreen(false);
      await Future.delayed(const Duration(milliseconds: 300));
    }
    await tryMoveToScreenAndMaximize(mons[0]);
    // TBFDesk 1.4.28: the session went away during the awaits above (window
    // closed, Disconnect; mode is set to "windows" before this runs, the list
    // below was still empty, so closeDisplayWindowsNow had nothing to close):
    // open no display windows that would outlive it (Sciter: display windows
    // are children of the session window). No fallback to single either.
    if (_closing || ffi.closed || find(ffi) == null) {
      debugPrint('display mode windows: session closing, no display windows');
      return true;
    }
    _openedDisplayWindows = order.sublist(1);
    for (var k = 1; k < order.length; k++) {
      final m = mons[k < mons.length ? k : mons.length - 1];
      openMonitorInNewTabOrWindow(order[k], ffi.id, pi,
          screenRect: m, maximize: true);
    }
    return true;
  }

  // TBFDesk 1.4.28: the session window is about to close (or its session
  // went away): close the display windows it opened in "windows" mode now
  // (Sciter remote.rs detached -> close_all_display_windows). The list is
  // emptied FIRST, so the windows closing report back to nothing: no switch
  // to "all", and the saved mode of this peer stays "windows".
  Future<void> closeDisplayWindowsNow() async {
    // Final for this instance: _enterWindows must not open windows after it.
    _closing = true;
    if (mode.value != windows) return;
    final displays = _openedDisplayWindows;
    _openedDisplayWindows = [];
    if (displays.isEmpty) return;
    await _sendCloseDisplaySessions(displays);
    // TBFDesk 1.4.28: repeat the close like _closeDisplayWindows does: a
    // display window still coming up (opened through the main window, or a
    // re-used hidden one) misses the first close and would then stream and
    // control the remote with no session window. This window is only hidden
    // on close, so the timers still run. Not awaited: the close must not wait.
    // Skipped while a NEW session of this peer in this (re-used) window is in
    // "windows": the close matches peer id + opener window + display only,
    // and would hit that session's display windows (no per-session token is
    // carried to the display windows).
    for (final ms in [1500, 4000]) {
      Future.delayed(Duration(milliseconds: ms), () async {
        final cur = _byPeer[ffi.id];
        if (cur == null || identical(cur, this) || cur.mode.value != windows) {
          await _sendCloseDisplaySessions(displays);
        }
      });
    }
  }

  Future<void> _closeDisplayWindows() async {
    final displays = _openedDisplayWindows;
    _openedDisplayWindows = [];
    if (displays.isEmpty) return;
    await _sendCloseDisplaySessions(displays);
    // Opening a display window is asynchronous (the main window creates or re-uses one),
    // and a re-used, hidden window can take seconds to come up. A close sent before its
    // tab exists finds nothing, and the window then appears after all -- lab, monitor
    // re-plugged and the remote display unplugged right after: a display window left
    // open in "single". Repeat the close while the session is still out of "windows"
    // (a quick switch back must not lose its new windows).
    for (final ms in [1500, 4000]) {
      Future.delayed(Duration(milliseconds: ms), () async {
        if (mode.value != windows) await _sendCloseDisplaySessions(displays);
      });
    }
  }

  Future<void> _sendCloseDisplaySessions(List<int> displays) async {
    var ids = <int>[];
    try {
      ids = await DesktopMultiWindow.getAllSubWindowIds();
    } catch (e) {
      debugPrint('nemo display mode: failed to list windows: $e');
    }
    final args =
        jsonEncode({'id': ffi.id, 'opener': windowId, 'displays': displays});
    for (final id in ids) {
      if (id == windowId) continue;
      try {
        await DesktopMultiWindow.invokeMethod(
            id, kWindowEventNemoCloseDisplaySessions, args);
      } catch (e) {
        debugPrint('nemo display mode: failed to close window $id: $e');
      }
    }
  }

  // Monitors plugged in / out on EITHER side during a session (same as the Sciter UI,
  // remote.tis startTopologyWatch). On a change of the local monitor layout or the
  // remote display list, the mode the user chose for this peer (kNemoOptionDisplayMode,
  // not overwritten here) is applied again for what exists now: span/windows without a
  // second local monitor -> "all" for the time being, a remote with fewer than 2
  // displays -> single; when the monitor / display comes back, the chosen mode returns.
  // Re-entering also rebuilds every window and pointer mapping a monitor change leaves
  // stale (lab: after unplugging monitor 2, every click landed on the remote's bottom
  // edge).
  Future<void> _checkTopology() async {
    if (ffi.closed || find(ffi) == null) {
      _topoTimer?.cancel();
      return;
    }
    if (_busy) return;
    final mons = await refreshMonitors();
    final sig = '${mons.map((r) => '${r.left},${r.top},${r.width},${r.height}').join(';')}'
        '|${pi.displays.map((d) => '${d.x},${d.y},${d.width},${d.height}').join(';')}';
    if (_topoSig.isEmpty) {
      _topoSig = sig;
      return;
    }
    if (sig == _topoSig) return;
    _topoSig = sig;
    final want = await bind.sessionGetOption(
            sessionId: sessionId, arg: kNemoOptionDisplayMode) ??
        '';
    final chosen = (want == all || want == span || want == windows) ? want : single;
    var now = chosen;
    if (chosen != single && !supported) {
      now = single;
    } else if ((chosen == span || chosen == windows) && mons.length < 2) {
      now = all;
    }
    debugPrint('display topology changed: ${mons.length} local monitors, '
        '${pi.displays.length} remote displays; chosen $chosen, now $now');
    _busy = true;
    try {
      if (mode.value != single) await _setMode(single, false, null);
      if (now != single) await _setMode(now, false, null);
      // Windows minimizes a window whose monitor layout changed under it (lab: the RDP
      // session reconnecting with one monitor left the session window parked at -32000):
      // bring it back, maximized on the monitor it is on now.
      try {
        final wc = WindowController.fromWindowId(windowId);
        if (await wc.isMinimized()) {
          debugPrint('display topology: session window was minimized -> maximized');
          await wc.maximize();
          // TBFDesk 1.4.28: shown and focused only then -- not on every remote
          // resolution change (Sciter reapplyDisplayMode steals no focus).
          await wc.show();
          await wc.focus();
        }
      } catch (e) {
        debugPrint('display topology: could not restore the window: $e');
      }
    } finally {
      _busy = false;
    }
  }

  // A window this one opened for a display was closed. On purpose (we left
  // "windows"): nothing to do. By hand: that display would be streamed into
  // nothing, so the session returns to "all" in this window.
  void onDisplayWindowClosed(int display) {
    if (mode.value != windows || !_openedDisplayWindows.contains(display)) {
      return;
    }
    _openedDisplayWindows.remove(display);
    Future.delayed(Duration.zero, () => setMode(all));
  }

  // The mode last chosen for this peer, once per session, after the window
  // has settled (Sciter header.tis updatePi). Not persisted again, so a mode
  // that cannot apply today (span without a second monitor) keeps the choice
  // made on the docked machine.
  Future<void> restoreSaved() async {
    if (_restoreStarted) return;
    _restoreStarted = true;
    // Only the session's own window gets here (not display windows): watch for
    // monitors plugged in / out on either side for the rest of the session.
    _topoTimer ??= Timer.periodic(
        const Duration(seconds: 2), (_) => _checkTopology());
    await Future.delayed(const Duration(milliseconds: 1200));
    if (ffi.closed || find(ffi) == null) {
      debugPrint('display mode: restore skipped (session closed or not registered)');
      return;
    }
    // Upstream's "use all my displays for the remote session" has already
    // opened its own windows; don't fight it.
    if (bind.sessionGetUseAllMyDisplaysForTheRemoteSession(
            sessionId: sessionId) ==
        'Y') {
      debugPrint('display mode: restore skipped (use all my displays is on)');
      return;
    }
    final saved = await bind.sessionGetOption(
            sessionId: sessionId, arg: kNemoOptionDisplayMode) ??
        '';
    if (saved != all && saved != span && saved != windows) {
      debugPrint('display mode: saved "$saved" -> single');
      return;
    }
    await _loadShown();
    if (mode.value != single || pi.currentDisplay == kAllDisplayValue) {
      debugPrint('display mode $saved: saved mode not restored (mode ${mode.value}, '
          'display ${pi.currentDisplay})');
      return;
    }
    await setMode(saved, persist: false);
  }
}

class _NemoDisplayModeMenu extends StatelessWidget {
  final FFI ffi;
  const _NemoDisplayModeMenu({Key? key, required this.ffi}) : super(key: key);

  static String _tipKey(String m) {
    switch (m) {
      case NemoDisplayMode.all:
        return 'nemo_mode_all_tip';
      case NemoDisplayMode.span:
        return 'nemo_mode_span_tip';
      case NemoDisplayMode.windows:
        return 'nemo_mode_windows_tip';
      default:
        return 'nemo_mode_single_tip';
    }
  }

  static IconData _icon(String m) {
    switch (m) {
      case NemoDisplayMode.all:
        return Icons.grid_view;
      case NemoDisplayMode.span:
        return Icons.open_in_full;
      case NemoDisplayMode.windows:
        return Icons.filter_none;
      default:
        return Icons.desktop_windows_outlined;
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = NemoDisplayMode.of(ffi);
    return Obx(() {
      final m = c.mode.value;
      // Rebuild the menu when these change, too.
      c.monitorCount.value;
      c.shownRaw.value;
      return _IconSubmenuButton(
        tooltip: _tipKey(m),
        icon: SizedBox(
          width: _ToolbarTheme.buttonSize,
          height: _ToolbarTheme.buttonSize,
          child: Center(child: Icon(_icon(m), size: 18, color: Colors.white)),
        ),
        ffi: ffi,
        color: _ToolbarTheme.blueColor,
        hoverColor: _ToolbarTheme.hoverBlueColor,
        menuChildrenGetter: (_) => _menuChildren(c),
      );
    });
  }

  List<Widget> _menuChildren(NemoDisplayMode c) {
    final multi = c.multiMonitor;
    final need = translate('nemo_mode_needs_monitor');
    Widget item(String m, bool needsMulti) {
      final enabled = !needsMulti || multi;
      final label = translate(_tipKey(m));
      final Widget button = RdoMenuButton<String>(
        value: m,
        groupValue: c.mode.value,
        onChanged: enabled
            ? (v) {
                if (v != null) c.setMode(v);
              }
            : null,
        ffi: ffi,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(_icon(m), size: 16).marginOnly(right: 8),
            Text(label),
          ],
        ),
      );
      // The multi-monitor modes stay visible on a one-monitor computer --
      // greyed, with the tooltip saying why.
      return enabled
          ? button
          : Tooltip(message: '$label – $need', child: button);
    }

    final children = <Widget>[
      item(NemoDisplayMode.single, false),
      item(NemoDisplayMode.all, false),
      Divider(),
      item(NemoDisplayMode.span, true),
      item(NemoDisplayMode.windows, true),
    ];
    // TBFDesk 1.4.28: "Show displays as individual windows", moved here from
    // the display chips' submenu (operator: the chips are in the top row now,
    // the checkbox goes with the other display options). Same option, same
    // condition as there (_MonitorMenu.supportIndividualWindows).
    if (!isWeb && c.pi.isSupportMultiDisplay) {
      children.add(Divider());
      children.add(_MonitorMenu.chooseDisplayBehavior(ffi));
    }
    // Display picker: which displays the multi-display modes show at once.
    final n = c.pi.displays.length;
    if (n >= 3) {
      final sel = c.selectedDisplays();
      children.add(Divider());
      children.add(Tooltip(
        message: translate('nemo_pick_tip'),
        child: Text(
          '${translate('nemo_pick_tip')}  (${sel.length}/$n)',
          style: const TextStyle(fontSize: 12, color: Colors.grey),
        ).marginSymmetric(horizontal: 12, vertical: 4),
      ));
      for (var i = 0; i < n; i++) {
        final d = c.pi.displays[i];
        final ticked = sel.contains(i);
        children.add(CkbMenuButton(
          value: ticked,
          // The last ticked display cannot be unticked.
          onChanged:
              (ticked && sel.length <= 1) ? null : (_) => c.toggleDisplay(i),
          ffi: ffi,
          child: Text(
              '${translate('nemo_display')} ${i + 1}  ·  ${d.width}×${d.height}'),
        ));
      }
      children.add(MenuButton(
        onPressed: sel.length == n ? null : () => c.selectAll(),
        ffi: ffi,
        child: Text(translate('nemo_pick_all')),
      ));
    }
    return children;
  }
}
