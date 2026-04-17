import re, hashlib, os, hmac, sqlite3
from cryptography.fernet import Fernet

# Encryption Key
ENC_KEY = Fernet.generate_key()

# Database Setup
# Using in-memory database 
conn = sqlite3.connect(":memory:")

# Stores username, email, password salt, and hashed password
conn.execute("""create table if not exists users (
    id integer primary key autoincrement,
    username text, email text, salt text, hash text)""")
conn.commit()

# 1. INPUT VALIDATION

def validate_username(u):
    # Check length constraint
    if len(u) < 4 or len(u) > 20:
        print("username must be 4-20 chars")
        return False

    # Allow only letters, numbers, underscore
    if not re.match(r"^[a-zA-Z0-9_]+$", u):
        print("only letters, numbers, underscore allowed")
        return False

    print("username ok")
    return True


def validate_email(e):
    # Basic email format validation using regex
    # Ensures correct structure before storing
    if re.match(r"^[\w\.-]+@[\w\.-]+\.\w{2,}$", e):
        print("email ok")
        return True

    print("invalid email")
    return False

# 2. PASSWORD HASHING
def hash_pw(password):
    # Ensures same password gives different hashes
    salt = os.urandom(16)
    # PBKDF2 hashing with SHA-256
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return salt.hex(), h.hex()

def check_pw(salt, stored, entered):
    h = hashlib.pbkdf2_hmac('sha256', entered.encode(),
                            bytes.fromhex(salt), 100000)
    return hmac.compare_digest(h.hex(), stored)

# 3. SQL INJECTION PREVENTION

def register(uname, email, salt, h):
    # Prevents SQL injection by treating input as data
    conn.execute("insert into users (username,email,salt,hash) values (?,?,?,?)",
                 (uname, email, salt, h))
    conn.commit()
    print("user registered")

def find_user(uname):
    return conn.execute("select * from users where username=?", (uname,)).fetchone()

# 4. ENCRYPTION / DECRYPTION

def encrypt(text):
    # Provides confidentiality and integrity
    return Fernet(ENC_KEY).encrypt(text.encode())

def decrypt(token):
    try:
        # Decrypt token back to original text
        return Fernet(ENC_KEY).decrypt(token).decode()
    except:
        return None

# 5. LOGIN SYSTEM (Secure Authentication & Error Handling)
def login(uname, pw):
    try:
        user = find_user(uname)
        if not user or not check_pw(user[3], user[4], pw):
            # Prevents user enumeration attack
            print("invalid credentials")
            return False

        print(f"welcome {user[1]}")
        return True

    except Exception as e:
        # Log real error internally (simulated here)
        print(f"[log] {e}")
        # Prevents leakage of system details
        print("something went wrong")
        return False

# MENU SYSTEM

def menu():
    print("\n== Secure Coding Lab CA ==")
    print("1. Input Validation")
    print("2. Password Hashing")
    print("3. Register User (SQL Injection Prevention)")
    print("4. Encrypt / Decrypt")
    print("5. Login (Error Handling)")
    print("6. Exit")

    # Take user choice
    return input("choice: ").strip()

# MAIN PROGRAM LOOP

def main():
    while True:
        c = menu()

        #Input Validation
        if c == "1":
            validate_username(input("enter username: "))
            validate_email(input("enter email: "))

        #Password Hashing
        elif c == "2":
            pw = input("enter password: ")

            # Generate salt + hash
            salt, h = hash_pw(pw)
            print(f"salt: {salt[:16]}...")
            print(f"hash: {h[:25]}...")

            r = input("re-enter to verify: ")
            print("match:", check_pw(salt, h, r))

        #Registration + SQL Injection Demo
        elif c == "3":
            u = input("username: ")
            e = input("email: ")
            p = input("password: ")

            # Validate before storing
            if validate_username(u) and validate_email(e):
                s, h = hash_pw(p)
                register(u, e, s, h)

            print("\nnow try sql injection in search:")
            q = input("search username: ")
            res = find_user(q)

            # If injection attempted, it will fail safely
            print("found:", res[1] if res else "nothing (injection blocked if you tried)")

        #Encryption
        elif c == "4":
            text = input("enter text to encrypt: ")

            enc = encrypt(text)
            print(f"encrypted: {enc[:40]}...")

            # Decrypt and display
            print("decrypted:", decrypt(enc))

        #Login
        elif c == "5":
            u = input("username: ")
            p = input("password: ")
            login(u, p)

        #Exit 
        elif c == "6":
            break


# Run program
main()
