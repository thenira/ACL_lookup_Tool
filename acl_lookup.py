import ipaddress

class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def colorize_result(result):
    if "PERMIT" in result:
        return f"{Colors.GREEN}{result}{Colors.RESET}"
    elif "DENY" in result or "No matching rule" in result:
        return f"{Colors.RED}{result}{Colors.RESET}"
    else:
        return f"{Colors.YELLOW}{result}{Colors.RESET}"
    
def summarize_verdict(rows):
    print(f"\n{Colors.BOLD}SUMMARY{Colors.RESET}")
    print("-" * 40)

    blocked_reasons = []

    for row in rows:
        result = row["result"]
        if "DENY" in result or "No matching rule" in result:
            blocked_reasons.append(f"Blocked on {row['interface']} ({result})")

    if not blocked_reasons:
        print(f"{Colors.GREEN}✅ This traffic IS currently permitted.{Colors.RESET}")
    else:
        print(f"{Colors.RED}❌ This traffic is NOT currently permitted.{Colors.RESET}")
        for reason in blocked_reasons:
            print(f"   - {reason}")
        print(f"{Colors.YELLOW}   A new ACL rule may be required.{Colors.RESET}")

def print_banner():
    print(f"{Colors.CYAN}{Colors.BOLD}")
    print("=" * 60)
    print("  CISCO ACL LOOKUP TOOL")
    print("  Checks whether a traffic flow is already permitted")
    print("  by existing ACLs on this router's config.")
    print("=" * 60)
    print(Colors.RESET)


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

#Final combined report -- one row per IP (source, destination), each with its
#route classification, bound ACLs, and whether an existing rule already
#covers the requested flow.

def build_full_report(src_ip, dst_ip, protocol, port, interfaces, static_routes, acls):
    rows = []

    for ip, direction in [(src_ip, "in"), (dst_ip, "out")]:
        _, interface, route_type = classify_route(ip, interfaces, static_routes)
        acl_in, acl_out = get_acls_for_interface(interface, interfaces)

        if direction == "in":
            acl_name = acl_in
        else:
            acl_name = acl_out

        result = check_acl(acl_name, acls, src_ip, dst_ip, protocol, port) if acl_name else "No ACL configured"

        rows.append({
            "ip": ip,
            "interface": interface if interface else "-",
            "acl_in": acl_in if acl_in else "-",
            "acl_out": acl_out if acl_out else "-",
            "route": route_type,
            "result": f"[{acl_name}] {result}" if acl_name else result,
        })

    return rows

def print_full_report(rows):
    print(f"{'IP':<16} {'INTERFACE':<20} {'ACL IN':<10} {'ACL OUT':<10} {'ROUTE':<20} {'RESULT'}")
    print("=" * 110)
    for row in rows:
        print(f"{str(row['ip']):<16} {row['interface']:<20} {row['acl_in']:<10} {row['acl_out']:<10} {row['route']:<20} {row['result']}")


def main():
    
    print_banner()
    
    src_ip = input("Enter Source IP/Hostname: ")
    validate_ip(src_ip)
    print("=" * 82)

    dst_ip = input("Enter Destination IP/Hostname: ")
    validate_ip(dst_ip)
    print("=" * 82)

    dst_proc = input("Enter Destination Protocol: ")
    dst_proc = validate_proc(dst_proc)          # <-- capture the normalized value
    print("=" * 82)

    dst_port = input("Enter Destination Port Number: ")
    dst_port = validate_port(dst_port)          # <-- capture the normalized value
    print("=" * 82)

    config_path = input("Enter the Configuration File Path: ")
    full_config = read_config(config_path)

    interfaces_info = parse_interfaces(full_config)
    static_routes = parse_static_routes(full_config)
    acls = parse_acls(full_config)

    rows = build_full_report(src_ip, dst_ip, dst_proc, dst_port, interfaces_info, static_routes, acls)
    print_full_report(rows)
    summarize_verdict(rows)


if __name__ == "__main__":
    main()