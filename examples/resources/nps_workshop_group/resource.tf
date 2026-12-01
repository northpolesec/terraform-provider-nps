# A local group for users who need an exception to the groups synced from the
# identity provider. Members are usernames of existing Workshop users.
resource "nps_workshop_group" "exceptions" {
  name        = "engineering-exceptions"
  description = "Engineers who need the relaxed policy"
  tags        = ["relaxed"]
  members     = ["alice@example.com", "bob@example.com"]
}

# A tag applies to hosts only when it is in the enabled tag order.
resource "nps_workshop_tag_order" "this" {
  tags = ["relaxed", "default"]
}
