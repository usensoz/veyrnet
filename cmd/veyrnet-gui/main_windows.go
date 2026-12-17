package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/usensoz/veyrnet/internal/agent"
	"github.com/usensoz/veyrnet/internal/api"
	"github.com/usensoz/veyrnet/internal/config"
	"github.com/usensoz/veyrnet/internal/ipc"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const trayMessage = co.WM_APP + 1
const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const settingsKey = `Software\Veyrnet\Desktop`

type desktop struct {
	window                             *ui.Main
	server, name, token, detail        *ui.Edit
	status                             *ui.Static
	connect, disconnect                *ui.Button
	current                            agent.Status
	cancel                             context.CancelFunc
	ctx                                context.Context
	busy, loaded, tray, hideOnMinimize bool
	dark                               bool
	darkBrush                          win.HBRUSH
}

func main() {
	runtime.LockOSThread()
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(api.Version)
		return
	}
	if !config.Privileged() {
		exe, err := os.Executable()
		if err == nil {
			path, _ := windows.UTF16PtrFromString(exe)
			runAs, _ := windows.UTF16PtrFromString("runas")
			err = windows.ShellExecute(0, runAs, path, nil, nil, int32(co.SW_SHOWNORMAL))
		}
		if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
			win.HWND(0).MessageBox("Veyrnet requires an elevated Windows administrator to reach the local agent.", "Veyrnet", co.MB_ICONWARNING)
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := &desktop{ctx: ctx, cancel: cancel, hideOnMinimize: preference("MinimizeToTray", true), dark: preference("Dark", false)}
	app.show()
}

func (d *desktop) show() {
	d.window = ui.NewMain(ui.OptsMain().Title("Veyrnet").Size(ui.Dpi(684, 514)).Center(true).ProcessDlgMsgs(true))
	label := func(text string, x, y int) *ui.Static {
		return ui.NewStatic(d.window, ui.OptsStatic().Text(text).Position(ui.Dpi(x, y)))
	}
	button := func(text string, x, y, width int, action func()) *ui.Button {
		value := ui.NewButton(d.window, ui.OptsButton().Text(text).Position(ui.Dpi(x, y)).Width(ui.DpiX(width)))
		value.On().BnClicked(action)
		return value
	}
	field := func(x, y, width int) *ui.VarOptsEdit {
		return ui.OptsEdit().Position(ui.Dpi(x, y)).Width(ui.DpiX(width)).Layout(ui.LAY_RESIZE_HOLD)
	}
	label("Controller HTTPS address", 24, 20)
	d.server = ui.NewEdit(d.window, field(24, 40, 620))
	label("Device name", 24, 78)
	d.name = ui.NewEdit(d.window, ui.OptsEdit().Position(ui.Dpi(24, 98)).Width(ui.DpiX(192)))
	label("Enrollment key (first connection)", 240, 78)
	d.token = ui.NewEdit(d.window, field(240, 98, 404).CtrlStyle(co.ES_AUTOHSCROLL|co.ES_PASSWORD))
	d.connect = button("&Connect", 24, 136, 100, func() {
		request := ipc.Request{Action: "up", Server: strings.TrimSpace(d.server.Text()), Name: strings.TrimSpace(d.name.Text()), Token: strings.TrimSpace(d.token.Text())}
		d.token.SetText("")
		d.submit(request)
	})
	d.disconnect = button("&Disconnect", 132, 136, 100, func() { d.submit(ipc.Request{Action: "down"}) })
	button("Copy mesh IP", 240, 136, 110, d.copyIP)
	button("Diagnostics", 358, 136, 105, func() { d.submit(ipc.Request{Action: "doctor"}) })
	button("Settings", 471, 136, 79, d.settings)
	button("About", 558, 136, 86, func() {
		d.window.Hwnd().MessageBox("Veyrnet "+api.Version+"\r\nUmut Şensöz\r\nVeyrNet Noncommercial Source License 1.0\r\nhttps://zelrah.dev", "About Veyrnet", co.MB_ICONINFORMATION)
	})
	d.status = ui.NewStatic(d.window, ui.OptsStatic().Text("Reading agent status...").Position(ui.Dpi(24, 177)).Size(ui.Dpi(620, 22)).Layout(ui.LAY_RESIZE_HOLD))
	label("Peers", 24, 212)
	d.detail = ui.NewEdit(d.window, ui.OptsEdit().Position(ui.Dpi(24, 235)).Width(ui.DpiX(620)).Height(ui.DpiY(218)).
		Layout(ui.LAY_RESIZE_RESIZE).CtrlStyle(co.ES_MULTILINE|co.ES_READONLY|co.ES_AUTOVSCROLL).
		WndStyle(co.WS_CHILD|co.WS_VISIBLE|co.WS_TABSTOP|co.WS_VSCROLL))
	d.window.On().WmCreate(func(_ ui.WmCreate) int {
		host, _ := os.Hostname()
		if !api.Label(host) {
			host = "windows-node"
		}
		d.name.SetText(host).LimitText(63)
		d.token.LimitText(43)
		d.server.LimitText(2048)
		d.tray = setTray(d.window.Hwnd(), true)
		d.applyTheme()
		_ = d.window.Hwnd().SetTimer(1, 5000)
		d.submit(ipc.Request{Action: "status"})
		return 0
	})
	d.window.On().WmCtlColorStatic(d.color)
	d.window.On().WmCtlColorEdit(d.color)
	d.window.On().WmEraseBkgnd(d.erase)
	d.window.On().WmGetMinMaxInfo(func(message ui.WmGetMinMaxInfo) {
		w, h := ui.Dpi(684, 514)
		message.Info().PtMinTrackSize.X = int32(w)
		message.Info().PtMinTrackSize.Y = int32(h)
	})
	d.window.On().WmTimer(1, func() {
		if d.window.Hwnd().IsWindowVisible() {
			d.submit(ipc.Request{Action: "status"})
		}
	})
	if taskbarCreated, err := win.RegisterWindowMessage("TaskbarCreated"); err == nil {
		d.window.On().Wm(taskbarCreated, func(ui.Wm) uintptr {
			d.tray = setTray(d.window.Hwnd(), true)
			if !d.tray {
				d.window.Hwnd().ShowWindow(co.SW_RESTORE)
			}
			return 0
		})
	}
	d.window.On().Wm(co.WM_SIZE, func(message ui.Wm) uintptr {
		if message.WParam == 1 && d.tray && d.hideOnMinimize {
			d.window.Hwnd().ShowWindow(co.SW_HIDE)
		}
		return 0
	})
	d.window.On().Wm(trayMessage, func(message ui.Wm) uintptr {
		switch co.WM(message.LParam) {
		case co.WM_LBUTTONUP, co.WM_LBUTTONDBLCLK, co.WM_RBUTTONUP:
			d.window.Hwnd().ShowWindow(co.SW_RESTORE)
			d.window.Hwnd().SetForegroundWindow()
			d.submit(ipc.Request{Action: "status"})
		}
		return 0
	})
	d.window.On().WmDestroy(func() {
		d.cancel()
		if d.tray {
			setTray(d.window.Hwnd(), false)
		}
		if d.darkBrush != 0 {
			_ = d.darkBrush.DeleteObject()
		}
	})
	d.window.RunAsMain()
}

func (d *desktop) submit(request ipc.Request) {
	if d.busy {
		return
	}
	d.busy = true
	d.connect.Hwnd().EnableWindow(false)
	d.disconnect.Hwnd().EnableWindow(false)
	go func() {
		result, err := ipc.Call(d.ctx, config.State("agent"), request)
		if d.ctx.Err() != nil {
			return
		}
		d.window.UiThread(func() { d.finish(request.Action, result, err) })
	}()
}

func (d *desktop) finish(action string, result ipc.Response, err error) {
	d.busy = false
	d.connect.Hwnd().EnableWindow(true)
	d.disconnect.Hwnd().EnableWindow(true)
	if err == nil && result.Error != "" {
		err = errors.New(result.Error)
	}
	if err != nil {
		d.status.Hwnd().SetWindowText(err.Error())
		if action == "status" {
			d.current = agent.Status{}
			d.detail.SetText("")
		}
		return
	}
	if action == "doctor" {
		var text bytes.Buffer
		if json.Indent(&text, result.Data, "", "  ") == nil {
			d.window.Hwnd().MessageBox(text.String(), "Veyrnet diagnostics", co.MB_ICONINFORMATION)
		}
		return
	}
	if err := json.Unmarshal(result.Data, &d.current); err != nil {
		d.status.Hwnd().SetWindowText("Could not read agent status")
		return
	}
	if !d.loaded {
		d.server.SetText(d.current.Server)
		if d.current.Node != "" {
			d.name.SetText(d.current.Node)
		}
		d.loaded = true
	}
	d.status.Hwnd().SetWindowText(fmt.Sprintf("Controller %s    ·    Device %s    ·    Mesh IP %s", d.current.Controller, d.current.Authentication, value(d.current.IP)))
	if d.current.Issue != "" {
		d.status.Hwnd().SetWindowText(d.current.Issue)
	}
	var text strings.Builder
	for _, peer := range d.current.Peers {
		fmt.Fprintf(&text, "%s   %s   %s\r\nReceived %d bytes   Sent %d bytes\r\n\r\n", peer.Name, peer.IP, peer.Path, peer.Received, peer.Sent)
	}
	if text.Len() == 0 {
		text.WriteString("No authorized peers")
	}
	if next := text.String(); next != d.detail.Text() {
		d.detail.SetText(next)
	}
}

func value(text string) string {
	if text == "" {
		return "—"
	}
	return text
}

func (d *desktop) copyIP() {
	if d.current.IP == "" {
		return
	}
	c, err := win.OpenClipboard(d.window.Hwnd())
	if err != nil {
		d.status.Hwnd().SetWindowText(err.Error())
		return
	}
	defer c.CloseClipboard()
	text, _ := windows.UTF16FromString(d.current.IP)
	if err = c.EmptyClipboard(); err == nil {
		data := make([]byte, 0, len(text)*2)
		for _, char := range text {
			data = binary.LittleEndian.AppendUint16(data, char)
		}
		err = c.SetClipboardData(co.CF_UNICODETEXT, data)
	}
	if err != nil {
		d.status.Hwnd().SetWindowText(err.Error())
	}
}

func preference(name string, defaultValue bool) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return defaultValue
	}
	defer k.Close()
	value, _, err := k.GetIntegerValue(name)
	if err != nil {
		return defaultValue
	}
	return value == 1
}
