import QtQuick
import Quickshell.Io
import "Model.js" as Model

// A disposable process/collector per request. Only bounded worker output ever
// reaches the shared shell; cancel/completion dispose the collector entirely.
Item {
  id: root
  property var _active: null
  property var _callback: null
  readonly property bool running: _active !== null
  readonly property string workerPath: decodeURIComponent(Qt.resolvedUrl("gpg-worker.py").toString().replace(/^file:\/\//, ""))

  signal pinentryLaunched()

  function start(args, inputText, callback) {
    if (running || !args) return false
    var input = inputText === undefined || inputText === null ? "" : String(inputText)
    _callback = callback || null
    _active = runComponent.createObject(root, {
      command: ["python3", "-I", "-B", workerPath].concat(args), payload: input
    })
    _active.running = true
    deadline.restart()
    startupDeadline.restart()
    return true
  }

  function _retire(run, stop) {
    if (!run || run.retiring) return
    run.retiring = true
    run.payload = ""
    if (stop && !run.exited) {
      // Let SIGTERM reach the worker so it can kill and reap gpg's session;
      // fall back to forced teardown if it does not exit promptly.
      run.running = false
      run.retireTimer.restart()
    } else {
      run.destroy()
    }
  }

  function cancel() {
    deadline.stop()
    startupDeadline.stop()
    var run = _active
    _active = null
    _callback = null
    _retire(run, true)
  }

  function _finish(run, failure) {
    if (!run || _active !== run) return
    if (!failure && (!run.exited || !run.drained)) return
    var result = { exitCode: -1, stdout: "", status: [], errorCode: failure || "worker-failed" }
    if (!failure) {
      try {
        var parsed = JSON.parse(run.output.text)
        var statusBytes = 0
        if (Array.isArray(parsed.statusLines)) {
          for (var i = 0; i < parsed.statusLines.length; i++) {
            if (typeof parsed.statusLines[i] !== "string") { statusBytes = Model.MAX_STATUS_BYTES + 1; break }
            statusBytes += parsed.statusLines[i].length + 1
            if (statusBytes > Model.MAX_STATUS_BYTES) break
          }
        }
        if (typeof parsed.stdout === "string" && parsed.stdout.length <= Model.MAX_OUTPUT_BYTES &&
            Array.isArray(parsed.statusLines) && statusBytes <= Model.MAX_STATUS_BYTES &&
            typeof parsed.exitCode === "number") {
          result = { exitCode: parsed.exitCode, stdout: parsed.stdout,
            status: Model.parseStatus(parsed.statusLines), errorCode: parsed.errorCode || "" }
        }
      } catch (e) { /* Fail closed without logging any response data. */ }
    }
    var cb = _callback
    deadline.stop()
    startupDeadline.stop()
    _callback = null
    _active = null
    _retire(run, !!failure)
    if (cb) cb(result)
  }

  Timer {
    id: deadline
    interval: 125000
    onTriggered: if (root._active) root._finish(root._active, "timeout")
  }
  Timer {
    id: startupDeadline
    interval: 3000
    onTriggered: if (root._active && !root._active.hasStarted) root._finish(root._active, "worker-failed")
  }

  Component {
    id: runComponent
    Process {
      id: run
      property string payload: ""
      property bool exited: false
      property bool drained: false
      property bool hasStarted: false
      property bool retiring: false
      property alias output: collector
      property Timer retireTimer: Timer {
        interval: 80
        onTriggered: run.destroy()
      }
      stdinEnabled: true
      onStarted: {
        hasStarted = true
        if (run.retiring) {
          payload = ""
          stdinEnabled = false
          running = false
          return
        }
        write(payload)
        payload = ""
        stdinEnabled = false
      }
      onExited: {
        run.exited = true
        if (run.retiring) {
          retireTimer.stop()
          run.destroy()
          return
        }
        Qt.callLater(function() { root._finish(run, "") })
      }
      stdout: StdioCollector {
        id: collector
        onStreamFinished: {
          if (run.retiring) return
          run.drained = true
          Qt.callLater(function() { root._finish(run, "") })
        }
      }
      stderr: SplitParser {
        onRead: function(line) { if (!run.retiring && line === "PINENTRY_LAUNCHED") root.pinentryLaunched() }
      }
    }
  }
}
