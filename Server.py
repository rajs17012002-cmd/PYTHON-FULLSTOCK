from flask import Flask, jsonify, request
from flask_cors import CORS
import pymysql
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)
CORS(app)


db = pymysql.connect(
    host="localhost",
    user="root",
    password="root@root123",
    database="authdb",
    cursorclass=pymysql.cursors.DictCursor
)


ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash("admin123")



def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        role = request.headers.get("role")
        if role != "admin":
            return jsonify({"message": "Unauthorized"}), 403
        return f(*args, **kwargs)
    return decorated



@app.route("/getuser", methods=["GET"])
@admin_required
def get_users():
    with db.cursor() as cursor:
        cursor.execute(
            "SELECT id, name, email, mobile, username FROM users"
        )
        users = cursor.fetchall()
    return jsonify({"data": users}), 200



@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()

    name = data.get("name")
    email = data.get("email")
    mobile = data.get("mobile")
    username = data.get("username")
    password = data.get("password")

    if not all([name, email, mobile, username, password]):
        return jsonify({"message": "All fields are required"}), 400

    hashed_password = generate_password_hash(password)

    try:
        with db.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO users (name, email, mobile, username, password)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (name, email, mobile, username, hashed_password)
            )
            db.commit()
    except pymysql.err.IntegrityError:
        return jsonify({"message": "Username already exists"}), 409

    return jsonify({"message": "Signup successful"}), 201



@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"message": "Username and password required"}), 400

 
    if username == ADMIN_USERNAME:
        if check_password_hash(ADMIN_PASSWORD_HASH, password):
            return jsonify({
                "message": "Admin login successful",
                "user": {
                    "username": ADMIN_USERNAME,
                    "role": "admin"
                }
            }), 200
        return jsonify({"message": "Invalid admin password"}), 401

   
    with db.cursor() as cursor:
        cursor.execute(
            "SELECT * FROM users WHERE username=%s",
            (username,)
        )
        user = cursor.fetchone()

    if not user:
        return jsonify({"message": "User not found"}), 404

    if not check_password_hash(user["password"], password):
        return jsonify({"message": "Invalid password"}), 401

    return jsonify({
        "message": "Login successful",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "mobile": user["mobile"],
            "username": user["username"],
            "role": "user"
        }
    }), 200



@app.route("/admin/reset-password/<int:id>", methods=["PUT"])
@admin_required
def admin_reset_password(id):
    data = request.get_json()
    new_password = data.get("password")

    if not new_password:
        return jsonify({"message": "New password required"}), 400

    hashed_password = generate_password_hash(new_password)

    with db.cursor() as cursor:
        cursor.execute(
            "UPDATE users SET password=%s WHERE id=%s",
            (hashed_password, id)
        )
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"message": "User not found"}), 404

    return jsonify({"message": "Password reset successfully"}), 200



@app.route("/updateuser/<int:id>", methods=["PUT"])
@admin_required
def update_user(id):
    data = request.get_json()

    fields = []
    values = []

    if "name" in data:
        fields.append("name=%s")
        values.append(data["name"])

    if "email" in data:
        fields.append("email=%s")
        values.append(data["email"])

    if "mobile" in data:
        fields.append("mobile=%s")
        values.append(data["mobile"])

    if "username" in data:
        fields.append("username=%s")
        values.append(data["username"])

    if "password" in data:
        fields.append("password=%s")
        values.append(generate_password_hash(data["password"]))

    if not fields:
        return jsonify({"message": "No fields to update"}), 400

    values.append(id)

    with db.cursor() as cursor:
        cursor.execute(
            f"UPDATE users SET {', '.join(fields)} WHERE id=%s",
            values
        )
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"message": "User not found"}), 404

    return jsonify({"message": "User updated successfully"}), 200



@app.route("/deleteuser/<int:id>", methods=["DELETE"])
@admin_required
def delete_user(id):
    with db.cursor() as cursor:
        cursor.execute("DELETE FROM users WHERE id=%s", (id,))
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"message": "User not found"}), 404

    return jsonify({"message": "User deleted successfully"}), 200



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
