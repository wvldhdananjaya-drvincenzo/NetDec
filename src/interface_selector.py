from scapy.all import get_if_list


def list_interfaces():
    """
    Return all available network interfaces.
    """
    return get_if_list()


def validate_interface(interface):
    """
    Check whether selected/provided interface exists.
    """
    interfaces = list_interfaces()

    if interface not in interfaces:
        raise ValueError(
            f"Interface '{interface}' not found. Available interfaces: {interfaces}"
        )

    return True


def choose_interface():
    """
    Display available interfaces and let user choose one.
    """

    interfaces = list_interfaces()

    if not interfaces:
        raise RuntimeError("No network interfaces found.")

    print("=" * 60)
    print("Available Network Interfaces")
    print("=" * 60)

    for index, interface in enumerate(interfaces, start=1):
        print(f"[{index}] {interface}")

    print("=" * 60)

    while True:
        choice = input("Choose interface number: ").strip()

        if not choice.isdigit():
            print("[ERROR] Please enter a valid number.")
            continue

        choice = int(choice)

        if 1 <= choice <= len(interfaces):
            selected_interface = interfaces[choice - 1]
            print(f"[INFO] Selected interface: {selected_interface}")
            return selected_interface

        print("[ERROR] Invalid choice. Try again.")
