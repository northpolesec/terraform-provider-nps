resource "nps_workshop_sync_settings" "dev_settings" {
  tag = "dev"

  client_mode = "MONITOR"

  block_dialog {
    banned_message    = "This application is blocked. Contact IT for help."
    unknown_message   = "This application needs approval."
    event_detail_url  = "https://help.example.com/application"
    event_detail_text = "Ask IT"
  }

  # Empty strings use the host profile, then Santa defaults.
  # Omit a block to leave its setting unmanaged.
  removable_media_messages {
    banned_message  = "Removable media is blocked."
    remount_message = "Removable media has restricted access."
  }

  executable_integrity_policy          = "ENFORCE"
  disable_executable_integrity_recheck = false
  enable_standalone_password_fallback  = false

  linux_process_overrides = [{
    type              = "BINARY_PATH"
    value             = "/usr/bin/example"
    action            = "DENY"
    allow_read_access = false
  }]

  # Set to an empty string to explicitly clear a value inherited from a
  # lower-precedence tag. Omit the attribute entirely to leave it unset.
  allowed_path_regex = ""
  blocked_path_regex = ""

  cel_fallback_rule {
    expression = <<-EOT
      target.entitlements.exists(
        k, k == 'com.apple.security.hypervisor' || k == 'com.apple.security.virtualization'
      ) ? BLOCKLIST : UNSPECIFIED
    EOT
    custom_msg = "No hypervisors!"
  }

  on_demand_admin_mode {
    state                    = "ON_DEMAND_ADMIN_MODE_STATE_ENABLED"
    max_minutes              = 120
    default_duration_minutes = 15
    require_justification    = true
  }

  push_sync_interval = 300

  telemetry_enabled = true
  telemetry_filter_expressions = [
    "has(event.Execution) && event.Execution.Envs.exists(e, e.startsWith('GITHUB_TOKEN') && hash(e, 'GITHUB_TOKEN=(.*)'))"
  ]
}
