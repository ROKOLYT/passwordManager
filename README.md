# Password Manager

## Features
* Secure Authentication: User registration and login with master-password hashing.
* Encrypted Storage: All saved passwords are symmetrically encrypted using Fernet before being stored in the database.
* CRUD Management: Easily create, read, update, and delete your saved credentials.
* Session Controls: Strict session management with automatic timeouts for inactive users.
* Password Generator: Built-in tool to generate strong, randomized passwords of custom lengths.
* Statistics Dashboard: Visual breakdown of stored credentials by category.

## Technologies Used
* Backend: Python, Flask
* Database: SQLite
* Security: cryptography (Fernet), werkzeug.security
* Frontend: HTML/CSS, JavaScript, Bootstrap

## Local Setup & Installation

To run this project locally, you will need to set up a local environment and generate your own cryptographic key for the password manager.

1. Clone the repository
Run the following commands in your terminal:

```
git clone https://github.com/ROKOLYT/passwordManager.git
cd passwordManager
```

2. Install dependencies
Make sure you have Python installed, then install the required packages. (If using a virtual environment, activate it first).

```
pip install -r requirements.txt
```

3. Set up your environment variables
This application uses Fernet symmetric encryption to secure the passwords before storing them in the database. For security, the encryption key is not stored in the code.

* Create a new file in the root directory named .env
* Generate a new Fernet key. You can do this quickly in your terminal by running:

```    
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

* Copy the output and paste it into your new .env file exactly like this:

```
FERNET_KEY=your_newly_generated_key_here
```

4. Run the application
Start the Flask development server:

```
flask run
```

The application will be available at http://127.0.0.1:5000