import xml.etree.ElementTree as ET

def parse_nmap_xml(xml_data: str):
    root = ET.fromstring(xml_data)

    results = []
    for host in root.findall("host"):
        address = host.find("address[@addrtype='ipv4']")
        if address is None:
            address = host.find("address[@addrtype='ipv6']")
        if address is None:
            address = host.find("address")

        if address is None:
            continue

        ip = address.get("addr")

        status_element = host.find("status")
        state = (
            status_element.get("state")
            if status_element is not None
            else "unknown"
        )

        hostname_element = host.find(
            "./hostnames/hostname"
        )

        hostname = (
            hostname_element.get("name")
            if hostname_element is not None
            else None
        )

        services = []
        for port in host.findall("./ports/port"):
            state_element = port.find("state")
            service_element = port.find("service")
            services.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": (
                    state_element.get("state")
                    if state_element is not None
                    else "unknown"
                ),
                "service": (
                    service_element.get("name")
                    if service_element is not None
                    else None
                ),
                "product": (
                    service_element.get("product")
                    if service_element is not None
                    else None
                ),
                "version": (
                    service_element.get("version")
                    if service_element is not None
                    else None
                ),
                "extra_info": (
                    service_element.get("extrainfo")
                    if service_element is not None
                    else None
                ),
                "method": (
                    service_element.get("method")
                    if service_element is not None
                    else None
                ),
                "confidence": (
                    service_element.get("conf")
                    if service_element is not None
                    else None
                )
            })

        results.append({
            "ip": ip,
            "hostname": hostname,
            "state": state,
            "services": services
        })

    return results