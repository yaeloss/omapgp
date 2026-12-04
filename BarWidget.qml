import QtQuick
import Quickshell
import qs.Ui

// Lock icon in the bar; hosts the omaPGP panel. The shell routes
// `omarchy-shell shell toggle io.github.yaeloss.omapgp '{}'` to open()/close()
// here, which is how the keyboard shortcut reaches the same panel.
BarWidget {
  id: root
  moduleName: "io.github.yaeloss.omapgp"

  readonly property bool opened: panelLoader.item
    ? panelLoader.item.opened === true
    : false
  readonly property bool popoutSwitchClosing: panelLoader.item
    ? panelLoader.item.popoutSwitchClosing === true
    : false

  property bool _pendingOpen: false

  function open() {
    if (panelLoader.item) {
      panelLoader.item.open()
    } else {
      _pendingOpen = true
      panelLoader.active = true
    }
  }

  function close() {
    _pendingOpen = false
    if (panelLoader.item) panelLoader.item.close()
  }

  function toggle() {
    if (panelLoader.item) panelLoader.item.toggle()
    else open()
  }

  function closeForPopoutSwitch() {
    _pendingOpen = false
    if (panelLoader.item) panelLoader.item.closeForPopoutSwitch()
  }

  function injectPanel() {
    if (!panelLoader.item) return
    panelLoader.item.bar = root.bar
    panelLoader.item.anchorItem = button
    panelLoader.item.hostWidget = root
    panelLoader.item.settings = root.settings
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onBarChanged: injectPanel()
  onSettingsChanged: injectPanel()

  Loader {
    id: panelLoader
    active: false
    source: Qt.resolvedUrl("Panel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      if (root._pendingOpen) {
        root._pendingOpen = false
        item.open()
      }
      Qt.callLater(root.injectPanel)
    }
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "󰌾"
    active: root.opened
    useActiveColor: false
    tooltipText: "omaPGP"
    onPressed: function(buttonCode) {
      if (buttonCode === Qt.LeftButton) root.toggle()
    }
  }
}
