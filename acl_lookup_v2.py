import ipaddress

#IP Validation Function - checks if ip address that is being used is valid or not.

def validate_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        print(f"Invalid IP address: {ip_str}")
        exit()

    blocked_networks = [
        ipaddress.ip_network("0.0.0.0/8"), #Not Allowed by IETF
        ipaddress.ip_network("255.255.255.255/32"), #Broadcast Address
        ipaddress.ip_network("127.0.0.0/8"), #Loopback Address
        ipaddress.ip_network("224.0.0.0/4"), #Multicast IP range
        ipaddress.ip_network("240.0.0.0/4"), #Reserved for future use
    ]

    for network in blocked_networks:
        if ip in network:
            print(f"Invalid IP address: {ip_str} falls in a disallowed range ({network})")
            exit()

    return ip

#Protocol Validation - checks if it is TCP/UDP/ICMP

def validate_proc(proc_str):

    Allowed_Protocols = ["tcp", "udp", "icmp"]
    protocol_lower = proc_str.lower()

    if protocol_lower not in Allowed_Protocols:
        print(f"Invalid Protocol: {proc_str}. Must be one of {Allowed_Protocols}")
        exit()

    return protocol_lower

#Port Number Validation - checks if it is between 1 and 65535

def validate_port(port_str):

    if port_str.lower() == "any":
        return "any"

    try:
        port_num = int(port_str)
    except ValueError:
        print(f"Invalid Port: {port_str}. Must be between 1 and 65535, or 'any'")
        exit()

    if port_num < 1 or port_num > 65535:
        print(f"Invalid Port: {port_str}. Must be between 1 and 65535")
        exit()

    return port_num

#Command to read the file

def read_config(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except FileNotFoundError:
        print(f"Config file not found: {path}")
        exit()

#Parsing the interface information

def parse_interfaces(config_text):
    interfaces = {}
    current_interface = None

    for line in config_text.splitlines():
        stripped = line.strip()

        if stripped.startswith("interface "):
            current_interface = stripped.split("interface ")[1]
            interfaces[current_interface] = {
                "network": None,
                "acl_in": None,
                "acl_out": None,
            }

        elif current_interface and stripped.startswith("ip address "):
            parts = stripped.split()
            ip_addr, mask = parts[2], parts[3]
            interfaces[current_interface]["network"] = ipaddress.ip_network(f"{ip_addr}/{mask}", strict=False)

        elif current_interface and stripped.startswith("ip access-group "):
            parts = stripped.split()
            acl_name, direction = parts[2], parts[3]
            if direction == "in":
                interfaces[current_interface]["acl_in"] = acl_name
            else:
                interfaces[current_interface]["acl_out"] = acl_name

        elif stripped == "!":
            current_interface = None

    return interfaces

#Parsing the routing information

def parse_static_routes(config_text):
    static_routes = []

    for line in config_text.splitlines():
        stripped = line.strip()

        if stripped.startswith("ip route "):
            parts = stripped.split()
            network_ip = parts[2]
            mask = parts[3]
            next_hop_or_interface = parts[4]

            network = ipaddress.ip_network(f"{network_ip}/{mask}", strict=False)

            static_routes.append({
                "network": network,
                "next_hop_or_interface": next_hop_or_interface,
            })

    return static_routes

#Function to map next hop IP to interface

def resolve_next_hop_to_interface(next_hop_ip, interfaces):
    ip = ipaddress.ip_address(next_hop_ip)
    for name, data in interfaces.items():
        if data["network"] and ip in data["network"]:
            return name
    return None

#Function to classify the route type for an ip address
#Always returns a 3-item tuple: (ip, interface_name_or_None, route_type)

def classify_route(ip_str, interfaces, static_routes):
    ip = ipaddress.ip_address(ip_str)

    for name, data in interfaces.items():
        if data["network"] and ip in data["network"]:
            return ip, name, "Directly Connected"

    best_match = None
    for route in static_routes:
        if route["network"].prefixlen == 0:
            continue
        if ip in route["network"]:
            if best_match is None or route["network"].prefixlen > best_match["network"].prefixlen:
                best_match = route

    if best_match:
        return ip, _resolve_target(best_match["next_hop_or_interface"], interfaces), "Static"

    for route in static_routes:
        if route["network"].prefixlen == 0:
            return ip, _resolve_target(route["next_hop_or_interface"], interfaces), "Default"

    return ip, None, "Not Found"


def _resolve_target(target, interfaces):
    try:
        ipaddress.ip_address(target)  # it parses as an IP -> it's a next-hop, resolve it
        return resolve_next_hop_to_interface(target, interfaces)
    except ValueError:
        return target  # it wasn't a valid IP, so it must already be an interface name


def get_acls_for_interface(interface_name, interfaces):
    if interface_name not in interfaces:
        return None, None
    data = interfaces[interface_name]
    return data["acl_in"], data["acl_out"]

#ACL parsing

def parse_acls(config_text):
    acls = {}
    current_acl = None

    for line in config_text.splitlines():
        stripped = line.strip()

        if stripped.startswith("ip access-list "):
            parts = stripped.split()
            acl_type = parts[2]   # "standard" or "extended"
            acl_name = parts[3]
            current_acl = acl_name
            acls[current_acl] = {"type": acl_type, "lines": []}

        elif current_acl and (stripped.startswith("permit") or stripped.startswith("deny")):
            acls[current_acl]["lines"].append(stripped)

        elif stripped == "!":
            current_acl = None

    return acls

def split_acl_line(line, acl_type):
    tokens = line.split()
    action = tokens[0]  # "permit" or "deny"

    if acl_type == "standard":
        protocol = "ip"  # standard ACLs implicitly match any protocol
        remainder = tokens[1:]
    else:
        protocol = tokens[1]
        remainder = tokens[2:]

    return action, protocol, remainder

def parse_address_token(tokens, index):
    token = tokens[index]

    if token == "any":
        return ipaddress.ip_network("0.0.0.0/0"), index + 1

    if token == "host":
        ip = tokens[index + 1]
        return ipaddress.ip_network(f"{ip}/32"), index + 2

    # otherwise: it's "network wildcard_mask"
    network_ip = tokens[index]
    wildcard = tokens[index + 1]
    # wildcard masks are inverted compared to normal subnet masks
    inverted = ipaddress.IPv4Address(
        int(ipaddress.IPv4Address("255.255.255.255")) ^ int(ipaddress.IPv4Address(wildcard))
    )
    network = ipaddress.ip_network(f"{network_ip}/{inverted}", strict=False)
    return network, index + 2

def parse_acl_rule(action, protocol, remainder, acl_type):
    idx = 0
    source, idx = parse_address_token(remainder, idx)

    if acl_type == "standard":
        destination = ipaddress.ip_network("0.0.0.0/0")  # standard ACLs don't filter destination
    else:
        destination, idx = parse_address_token(remainder, idx)

    port = None
    if idx < len(remainder) and remainder[idx] == "eq":
        port = remainder[idx + 1]

    return {"action": action, "protocol": protocol, "source": source, "destination": destination, "port": port}

def rule_matches(rule, src_ip, dst_ip, protocol, port):
    if rule["protocol"] != "ip" and rule["protocol"] != protocol:
        return False

    if ipaddress.ip_address(src_ip) not in rule["source"]:
        return False

    if ipaddress.ip_address(dst_ip) not in rule["destination"]:
        return False

    if rule["port"] is not None:
        if port == "any":
            return False  # rule requires a specific port, but caller didn't specify one
        if str(port) != rule["port"]:
            return False

    return True

def check_acl(acl_name, acls, src_ip, dst_ip, protocol, port):
    if acl_name not in acls:
        return "No ACL configured"

    acl_type = acls[acl_name]["type"]

    for line in acls[acl_name]["lines"]:
        action, proto, remainder = split_acl_line(line, acl_type)
        rule = parse_acl_rule(action, proto, remainder, acl_type)

        if rule_matches(rule, src_ip, dst_ip, protocol, port):
            return f"{action.upper()} (matched: {line})"

    return "No matching rule (implicit deny)"

#Basic per-IP info -- interface, bound ACLs, and how the route was resolved.
#No verdict here; that's computed separately for the forward and response
#directions by evaluate_direction() below.

def build_full_report(src_ip, dst_ip, interfaces, static_routes):
    rows = []

    for ip in [src_ip, dst_ip]:
        _, interface, route_type = classify_route(ip, interfaces, static_routes)
        acl_in, acl_out = get_acls_for_interface(interface, interfaces)

        rows.append({
            "ip": ip,
            "interface": interface if interface else "-",
            "acl_in": acl_in if acl_in else "-",
            "acl_out": acl_out if acl_out else "-",
            "route": route_type,
        })

    return rows


#Evaluates one direction of the conversation (forward or response) across
#its two checkpoints: the ingress ACL where the packet enters the router,
#and the egress ACL where it leaves.
#
#label            - "FORWARDING" or "RESPONSE", just for display
#in_acl_name      - the inbound ACL bound on the ingress-side interface
#out_acl_name     - the outbound ACL bound on the egress-side interface
#eval_src/eval_dst- which IP is acting as source/destination for THIS
#                   direction (swapped for response traffic)
#port             - the port to check. Use "any" for response traffic,
#                   since the real reply uses the original source's
#                   ephemeral port, which was never an input and is
#                   different every connection -- there's no specific
#                   number to check it against. Passing "any" makes
#                   rule_matches() correctly match only rules that don't
#                   require a specific port (unconditional permits/denies,
#                   and "established" lines, which almost never carry an
#                   eq clause in real configs) and correctly skip rules
#                   that require a port we can't verify.

def evaluate_direction(label, in_acl_name, out_acl_name, eval_src, eval_dst, protocol, port, acls):
    in_result = check_acl(in_acl_name, acls, eval_src, eval_dst, protocol, port) if in_acl_name else "No ACL configured"
    out_result = check_acl(out_acl_name, acls, eval_src, eval_dst, protocol, port) if out_acl_name else "No ACL configured"

    in_permitted = in_result.startswith("PERMIT") or in_result == "No ACL configured"
    out_permitted = out_result.startswith("PERMIT") or out_result == "No ACL configured"

    return {
        "label": label,
        "flow": f"{eval_src} -> {eval_dst}",
        "in_acl": in_acl_name if in_acl_name else "-",
        "in_result": in_result,
        "out_acl": out_acl_name if out_acl_name else "-",
        "out_result": out_result,
        "permitted": in_permitted and out_permitted,
    }

def print_full_report(rows):
    print(f"{'IP':<16} {'INTERFACE':<20} {'ACL IN':<10} {'ACL OUT':<10} {'ROUTE':<20}")
    print("=" * 82)
    for row in rows:
        print(f"{str(row['ip']):<16} {row['interface']:<20} {row['acl_in']:<10} {row['acl_out']:<10} {row['route']:<20}")


def print_direction_result(result):
    print(f"\n{result['label']} TRAFFIC ({result['flow']})")
    print("-" * 60)
    print(f"  Ingress ACL [{result['in_acl']}]: {result['in_result']}")
    print(f"  Egress  ACL [{result['out_acl']}]: {result['out_result']}")
    if result["permitted"]:
        print("  \u2705 PERMITTED")
    else:
        print("  \u274c NOT PERMITTED")


def main():
    src_ip = input("Enter Source IP/Hostname: ")
    validate_ip(src_ip)
    print("=" * 82)

    dst_ip = input("Enter Destination IP/Hostname: ")
    validate_ip(dst_ip)
    print("=" * 82)

    dst_proc = input("Enter Destination Protocol: ")
    dst_proc = validate_proc(dst_proc)
    print("=" * 82)

    dst_port = input("Enter Destination Port Number: ")
    dst_port = validate_port(dst_port)
    print("=" * 82)

    config_path = input("Enter the Configuration File Path: ")
    full_config = read_config(config_path)

    interfaces_info = parse_interfaces(full_config)
    static_routes = parse_static_routes(full_config)
    acls = parse_acls(full_config)

    rows = build_full_report(src_ip, dst_ip, interfaces_info, static_routes)
    print_full_report(rows)

    # rows[0] is the source IP's info, rows[1] is the destination IP's info --
    # that ordering comes straight from the [src_ip, dst_ip] loop in build_full_report.
    ingress_interface_acl_in = rows[0]["acl_in"] if rows[0]["acl_in"] != "-" else None
    egress_interface_acl_out = rows[1]["acl_out"] if rows[1]["acl_out"] != "-" else None
    egress_interface_acl_in = rows[1]["acl_in"] if rows[1]["acl_in"] != "-" else None
    ingress_interface_acl_out = rows[0]["acl_out"] if rows[0]["acl_out"] != "-" else None

    forwarding = evaluate_direction(
        "FORWARDING", ingress_interface_acl_in, egress_interface_acl_out,
        src_ip, dst_ip, dst_proc, dst_port, acls
    )
    response = evaluate_direction(
        "RESPONSE", egress_interface_acl_in, ingress_interface_acl_out,
        dst_ip, src_ip, dst_proc, "any", acls
    )

    print_direction_result(forwarding)
    print_direction_result(response)

    print("\n" + "=" * 60)
    if forwarding["permitted"] and response["permitted"]:
        print("SUMMARY: \u2705 This conversation is fully permitted (both directions).")
    elif forwarding["permitted"] and not response["permitted"]:
        print("SUMMARY: \u26a0\ufe0f  Forward traffic is permitted, but the response is NOT.")
        print("         The initiating side will see this as a timeout/failed connection.")
    else:
        print("SUMMARY: \u274c Forward traffic is NOT permitted. Connection will not be established.")
    print("=" * 60)


if __name__ == "__main__":
    main()