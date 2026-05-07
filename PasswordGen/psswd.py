import string 
import secrets
import math

def gen_psswd(long = 16, include_symb=True):

    """
    Generates a cryptographically secure random password.
    Uses the 'secrets' module for security-sensitive applications.
    """

    # We define all the characters
    words = string.ascii_letters
    numbers = string.digits
    symbols = string.punctuation if include_symb else ""

    alphabet = words + numbers + symbols

    psswd = ''.join(secrets.choice(alphabet) for _ in range(long))

    return psswd

def entropy_calculator(psswd):
    """
    Calculates the Shannon entropy of the password to measure its strength.
    Formula: E = L * log2(R), where L is length and R is the character pool size.
    """

    length = len(psswd)
    pool_size = 0

    if any(c in string.ascii_lowercase for c in psswd): pool_size += 26
    if any(c in string.ascii_uppercase for c in psswd): pool_size += 26
    if any(c in string.ascii_lowercase for c in psswd): pool_size += 10
    if any(c in string.punctuation for c in psswd): pool_size += 32

    if pool_size == 0:
        return 0
    
    entropy = length * math.log2(pool_size)
    return round(entropy, 2)

def main():
    print ("--- Secure Password Generator ---")

    try: 
        user_length = int(input("Enter desired password length (e.g 16):"))

        if user_length < 8:
            print("Warning: Passwords shorter than 8 characters are easily cracked.")

        pwd = gen_psswd(user_length)
        entropy_bits = entropy_calculator(pwd)

        print("\n" + "="*40)
        print(f"Generated Password: {pwd}")
        print(f"Entropy Score:  {entropy_bits} bits")
        print("="*40)

        # Strength classification
        if entropy_bits < 60:
            print("Status: 🔴 WEAK (Increase length or use more character types)")

        elif entropy_bits < 80:
            print("Status: 🟡 GOOD")

        else:
            print("Status: 🟢 EXCELLENT")

    except ValueError:
        print("Error: Invalid input. Please enter a numerical value for length.")

if __name__ == "__main__":
    main()