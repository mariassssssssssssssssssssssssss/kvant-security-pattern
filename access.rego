package access
import rego.v1
default allow := false
allow if {
    input.channel == "network"
    input.user.role == "customer"
    input.resource.owner_id == input.user.id
}
allow if {
    input.channel == "network"
    input.user.role == "support-operator"
}
allow if {
    input.channel == "cluster-api"
    input.user.role == "cluster-admin"
    input.request.verb in {"get", "update"}
}
