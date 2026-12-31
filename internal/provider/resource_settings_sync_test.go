// Copyright 2026 North Pole Security, Inc.
package provider

import (
	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
	"context"
	"fmt"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"strings"
	"sync"
	"testing"
)

type fakeSyncSettingsClient struct {
	svcpb.WorkshopServiceClient
	mu        sync.Mutex
	settings  *apipb.SyncSettings
	lastWrite *apipb.SyncSettings
}

func (f *fakeSyncSettingsClient) DeleteSyncSettings(_ context.Context, _ *apipb.DeleteSyncSettingsRequest, _ ...grpc.CallOption) (*apipb.DeleteSyncSettingsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings = nil
	return apipb.DeleteSyncSettingsResponse_builder{}.Build(), nil
}

func (f *fakeSyncSettingsClient) UpdateSyncSettings(_ context.Context, in *apipb.UpdateSyncSettingsRequest, _ ...grpc.CallOption) (*apipb.UpdateSyncSettingsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.settings == nil {
		f.settings = apipb.SyncSettings_builder{Tag: in.GetSyncSettings().GetTag()}.Build()
	}
	f.lastWrite = proto.CloneOf(in.GetSyncSettings())
	proto.Merge(f.settings, in.GetSyncSettings())
	// Workshop stores empty dialog strings as NULL and omits a block when
	// all its fields are NULL (internal/db/syncsettings.go).
	if bd := f.settings.GetBlockDialog(); bd != nil {
		if bd.GetBannedMessage() == "" {
			bd.ClearBannedMessage()
		}
		if bd.GetUnknownMessage() == "" {
			bd.ClearUnknownMessage()
		}
		if bd.GetEventDetailUrl() == "" {
			bd.ClearEventDetailUrl()
		}
		if bd.GetEventDetailText() == "" {
			bd.ClearEventDetailText()
		}
		if !bd.HasBannedMessage() && !bd.HasUnknownMessage() && !bd.HasEventDetailUrl() && !bd.HasEventDetailText() {
			f.settings.ClearBlockDialog()
		}
	}
	if rm := f.settings.GetRemovableMediaMessages(); rm != nil {
		if rm.GetBannedMessage() == "" {
			rm.ClearBannedMessage()
		}
		if rm.GetRemountMessage() == "" {
			rm.ClearRemountMessage()
		}
		if !rm.HasBannedMessage() && !rm.HasRemountMessage() {
			f.settings.ClearRemovableMediaMessages()
		}
	}
	return apipb.UpdateSyncSettingsResponse_builder{}.Build(), nil
}

func (f *fakeSyncSettingsClient) ListSyncSettings(_ context.Context, _ *apipb.ListSyncSettingsRequest, _ ...grpc.CallOption) (*apipb.ListSyncSettingsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var settings []*apipb.SyncSettings
	if f.settings != nil {
		settings = append(settings, proto.CloneOf(f.settings))
	}
	return apipb.ListSyncSettingsResponse_builder{SyncSettings: settings}.Build(), nil
}

func (f *fakeSyncSettingsClient) ListTelemetryConfigs(_ context.Context, _ *apipb.ListTelemetryConfigsRequest, _ ...grpc.CallOption) (*apipb.ListTelemetryConfigsResponse, error) {
	return apipb.ListTelemetryConfigsResponse_builder{}.Build(), nil
}

func TestSyncSettingsBlockDialogConverges(t *testing.T) {
	fake := &fakeSyncSettingsClient{}
	const address = "nps_workshop_sync_settings.test"
	dialogFields := []string{"banned_message", "unknown_message", "event_detail_url", "event_detail_text"}
	mediaFields := []string{"banned_message", "remount_message"}
	var steps []resource.TestStep
	for _, tc := range []struct {
		dialog           map[string]string
		media            map[string]string
		integrity        string
		recheck          *bool
		passwordFallback *bool
		linuxPath        *string
		prefixed         bool
	}{
		{passwordFallback: proto.Bool(true)},
		{passwordFallback: proto.Bool(false)},
		{},
		{dialog: map[string]string{"banned_message": "Blocked"}, media: map[string]string{"banned_message": "Media blocked"}, integrity: "ENFORCE", recheck: proto.Bool(false), linuxPath: proto.String("/usr/bin/tool")},
		{dialog: map[string]string{"unknown_message": "Unknown binary"}, media: map[string]string{"remount_message": "Read only"}, integrity: "EXECUTABLE_INTEGRITY_POLICY_REPORT", recheck: proto.Bool(true), linuxPath: proto.String("")},
		{dialog: map[string]string{"event_detail_url": "https://example.com/event"}},
		{dialog: map[string]string{"event_detail_text": "Ask IT"}},
		{dialog: map[string]string{"banned_message": "Blocked", "unknown_message": "Unknown binary", "event_detail_url": "https://example.com/event", "event_detail_text": "Ask IT"}, media: map[string]string{"banned_message": "Media blocked", "remount_message": "Read only"}},
		{dialog: map[string]string{"banned_message": "Contact support", "unknown_message": "Ask for approval", "event_detail_url": "https://example.com/help", "event_detail_text": "Get help"}, media: map[string]string{"banned_message": "Contact support", "remount_message": "Restricted access"}, integrity: "IGNORE", recheck: proto.Bool(false), linuxPath: proto.String("/opt/tool"), prefixed: true},
		{dialog: map[string]string{"banned_message": "", "unknown_message": "Ask for approval", "event_detail_url": "", "event_detail_text": "Get help"}, media: map[string]string{"banned_message": "", "remount_message": "Restricted access"}},
		{dialog: map[string]string{"banned_message": "", "unknown_message": "", "event_detail_url": "", "event_detail_text": ""}, media: map[string]string{"banned_message": "", "remount_message": ""}, linuxPath: proto.String("")},
		{},
	} {
		var config strings.Builder
		fmt.Fprintf(&config, "resource %q %q {\n tag = %q\n", "nps_workshop_sync_settings", "test", "dialog-test")
		var checks []resource.TestCheckFunc
		for name, values := range map[string]map[string]string{"block_dialog": tc.dialog, "removable_media_messages": tc.media} {
			if values == nil {
				checks = append(checks, resource.TestCheckNoResourceAttr(address, name))
				continue
			}
			fmt.Fprintf(&config, "%s {\n", name)
			for field, value := range values {
				fmt.Fprintf(&config, "  %s = %q\n", field, value)
				checks = append(checks, resource.TestCheckResourceAttr(address, name+"."+field, value))
			}
			config.WriteString("}\n")
		}
		if tc.integrity != "" {
			fmt.Fprintf(&config, "executable_integrity_policy = %q\n", tc.integrity)
			checks = append(checks, resource.TestCheckResourceAttr(address, "executable_integrity_policy", tc.integrity))
		}
		if tc.recheck != nil {
			fmt.Fprintf(&config, "disable_executable_integrity_recheck = %t\n", *tc.recheck)
			checks = append(checks, resource.TestCheckResourceAttr(address, "disable_executable_integrity_recheck", fmt.Sprint(*tc.recheck)))
		}
		if tc.passwordFallback != nil {
			fmt.Fprintf(&config, "enable_standalone_password_fallback = %t\n", *tc.passwordFallback)
			checks = append(checks, resource.TestCheckResourceAttr(address, "enable_standalone_password_fallback", fmt.Sprint(*tc.passwordFallback)))
		} else {
			checks = append(checks, resource.TestCheckNoResourceAttr(address, "enable_standalone_password_fallback"))
		}
		if tc.linuxPath != nil {
			if *tc.linuxPath == "" {
				config.WriteString("linux_process_overrides = []\n")
			} else {
				typ, action := "BINARY_PATH", "DENY"
				if tc.prefixed {
					typ, action = "FILE_ACCESS_PROCESS_TYPE_BINARY_PATH", "FILE_ACCESS_PROCESS_ACTION_DENY"
				}
				fmt.Fprintf(&config, "linux_process_overrides = [{ type = %q, value = %q, action = %q, allow_read_access = false }]\n", typ, *tc.linuxPath, action)
			}
		}
		config.WriteString("}\n")
		checks = append(checks, func(*terraform.State) error {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.settings == nil {
				return fmt.Errorf("sync settings are absent after apply")
			}
			// Check sent values separately from the normalized reads that Terraform refreshes.
			ss := fake.lastWrite
			dialog := ss.GetBlockDialog()
			media := ss.GetRemovableMediaMessages()
			for _, block := range []struct {
				name    string
				want    map[string]string
				fields  []string
				present bool
				has     []bool
				got     []string
			}{
				{"block_dialog", tc.dialog, dialogFields, dialog != nil, []bool{dialog.HasBannedMessage(), dialog.HasUnknownMessage(), dialog.HasEventDetailUrl(), dialog.HasEventDetailText()}, []string{dialog.GetBannedMessage(), dialog.GetUnknownMessage(), dialog.GetEventDetailUrl(), dialog.GetEventDetailText()}},
				{"removable_media_messages", tc.media, mediaFields, media != nil, []bool{media.HasBannedMessage(), media.HasRemountMessage()}, []string{media.GetBannedMessage(), media.GetRemountMessage()}},
			} {
				if block.present != (block.want != nil) {
					return fmt.Errorf("Workshop %s presence = %v, want %v", block.name, block.present, block.want != nil)
				}
				for i, field := range block.fields {
					value, present := block.want[field]
					if block.has[i] != present || (present && block.got[i] != value) {
						return fmt.Errorf("Workshop %s.%s = %q (present %v), want %q (present %v)", block.name, field, block.got[i], block.has[i], value, present)
					}
				}
			}
			if ss.HasExecutableIntegrityPolicy() != (tc.integrity != "") || (tc.integrity != "" && ss.GetExecutableIntegrityPolicy().String() != "EXECUTABLE_INTEGRITY_POLICY_"+strings.TrimPrefix(tc.integrity, "EXECUTABLE_INTEGRITY_POLICY_")) {
				return fmt.Errorf("Workshop executable integrity policy = %v (present %v), want %q", ss.GetExecutableIntegrityPolicy(), ss.HasExecutableIntegrityPolicy(), tc.integrity)
			}
			if ss.HasDisableExecutableIntegrityRecheck() != (tc.recheck != nil) || (tc.recheck != nil && ss.GetDisableExecutableIntegrityRecheck() != *tc.recheck) {
				return fmt.Errorf("Workshop recheck = %v (present %v), want %v", ss.GetDisableExecutableIntegrityRecheck(), ss.HasDisableExecutableIntegrityRecheck(), tc.recheck)
			}
			if ss.HasEnableStandalonePasswordFallback() != (tc.passwordFallback != nil) || (tc.passwordFallback != nil && ss.GetEnableStandalonePasswordFallback() != *tc.passwordFallback) {
				return fmt.Errorf("Workshop password fallback = %v (present %v), want %v (present %v)", ss.GetEnableStandalonePasswordFallback(), ss.HasEnableStandalonePasswordFallback(), tc.passwordFallback != nil && *tc.passwordFallback, tc.passwordFallback != nil)
			}
			if ss.HasLinuxProcessOverrides() != (tc.linuxPath != nil) {
				return fmt.Errorf("Workshop Linux overrides presence = %v, want %v", ss.HasLinuxProcessOverrides(), tc.linuxPath != nil)
			}
			overrides := ss.GetLinuxProcessOverrides().GetOverrides()
			if tc.linuxPath == nil || *tc.linuxPath == "" {
				if len(overrides) != 0 {
					return fmt.Errorf("Workshop Linux overrides = %v, want none", overrides)
				}
			} else if len(overrides) != 1 || overrides[0].GetType() != apipb.FileAccessProcessType_FILE_ACCESS_PROCESS_TYPE_BINARY_PATH || overrides[0].GetValue() != *tc.linuxPath || overrides[0].GetAction() != apipb.FileAccessProcessAction_FILE_ACCESS_PROCESS_ACTION_DENY || !overrides[0].HasAllowReadAccess() || overrides[0].GetAllowReadAccess() {
				return fmt.Errorf("Workshop Linux overrides = %v, want one binary-path DENY override for %q with allow_read_access false", overrides, *tc.linuxPath)
			}
			return nil
		})
		steps = append(steps, resource.TestStep{Config: config.String(), Check: resource.ComposeAggregateTestCheckFunc(checks...)})
		if tc.passwordFallback != nil {
			steps = append(steps, resource.TestStep{
				ResourceName:                         address,
				ImportState:                          true,
				ImportStateId:                        "dialog-test",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "tag",
			})
		}
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"nps": providerserver.NewProtocol6WithError(&fakeClientProvider{NPSProvider: &NPSProvider{version: "test"}, client: fake}),
		},
		CheckDestroy: func(*terraform.State) error {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.settings != nil {
				return fmt.Errorf("sync settings remain after destroy")
			}
			return nil
		},
		Steps: steps,
	})
}
