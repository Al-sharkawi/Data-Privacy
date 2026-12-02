import argparse

from bank import app
from bank.mitigation import respond


def main():
    parser = argparse.ArgumentParser(description="Fire a detection alert by hand to test the automatic response")
    parser.add_argument("rule", choices=["R1", "R2", "R3"])
    parser.add_argument("--ip", required=True)
    parser.add_argument("--user")
    args = parser.parse_args()

    with app.test_request_context():
        actions = respond({"rule": args.rule, "ip": args.ip, "username": args.user})
    print(f"\n{len(actions)} action(s) taken")


if __name__ == "__main__":
    main()
