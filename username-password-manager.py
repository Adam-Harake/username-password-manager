vault = {}

def add_credentials(username, password):
    """Add a username and password to the vault."""
    vault[username] = password
    print(f"Credentials for '{username}' added.")

def get_password(username):
    """Retrieve the password for a given username."""
    return vault.get(username, "Username not found.")

def delete_credentials(username):
    """Delete the credentials for a given username."""
    if username in vault:
        del vault[username]
        print(f"Credentials for '{username}' deleted.")
    else:
        print("Username not found.")

def list_usernames():
    """List all usernames in the vault."""
    return list(vault.keys())

while True:
    print("\nUsername-Password Manager")
    print("1. Add Credentials")
    print("2. Get Password")
    print("3. Delete Credentials")
    print("4. List Usernames")
    print("5. Exit")
    
    choice = input("Choose an option: ")
    
    if choice == '1':
        username = input("Enter username: ")
        password = input("Enter password: ")
        add_credentials(username, password)
    elif choice == '2':
        username = input("Enter username: ")
        print(f"Password: {get_password(username)}")
    elif choice == '3':
        username = input("Enter username: ")
        delete_credentials(username)
    elif choice == '4':
        print("Usernames:", list_usernames())
    elif choice == '5':
        print("Exiting...")
        break
    else:
        print("Invalid option. Please try again.")
            