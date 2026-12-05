import QtQuick
import QtQuick.Controls
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BorderSurface {
  id: root
  property string text: ""
  property bool selectable: false
  property string fontFamily: Style.font.family
  signal copyAllRequested()
  signal copySelectionRequested(string text)

  function clear() { text = "" }
  color: Style.controlFill(false, false, Commons.Color.popups.text, Commons.Color.accent)
  borderSpec: Border.controlSpec("normal", Commons.Color.popups.text, Commons.Color.accent)
  radius: Style.cornerRadius
  clip: true

  ScrollView {
    anchors.fill: parent
    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

    TextArea {
      id: area
      objectName: "plainTextOutput"
      text: root.text
      textFormat: TextEdit.PlainText
      readOnly: true
      // Mouse/keyboard selection can publish the primary selection on Wayland.
      enabled: root.selectable
      selectByMouse: root.selectable
      selectByKeyboard: root.selectable
      persistentSelection: root.selectable
      wrapMode: TextEdit.Wrap
      color: Commons.Color.popups.text
      selectionColor: Style.selectionFillFor(Commons.Color.popups.text, Commons.Color.accent)
      selectedTextColor: Commons.Color.popups.text
      font.family: root.fontFamily
      font.pixelSize: Style.font.body
      leftPadding: Style.spacing.controlPaddingX
      rightPadding: Style.spacing.controlPaddingX
      topPadding: Style.spacing.inputPaddingY
      bottomPadding: Style.spacing.inputPaddingY
      background: null

      ContextMenu.menu: Controls.Menu {
        Controls.MenuItem {
          text: "Copy"
          enabled: area.selectedText !== ""
          onTriggered: root.copySelectionRequested(area.selectedText)
        }
        Controls.MenuItem { text: "Copy all"; onTriggered: root.copyAllRequested() }
        Controls.MenuItem { text: "Select all"; onTriggered: area.select(0, area.length) }
      }

      Keys.onPressed: function(event) {
        if (event.matches(StandardKey.Copy)) {
          if (!event.isAutoRepeat) {
            if (area.selectedText !== "") root.copySelectionRequested(area.selectedText)
            else root.copyAllRequested()
          }
          event.accepted = true
        } else if (event.matches(StandardKey.SelectAll)) {
          area.select(0, area.length)
          event.accepted = true
        }
      }
    }
  }
}
