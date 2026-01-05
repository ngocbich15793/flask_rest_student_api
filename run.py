from app import create_app

app = create_app()

if __name__ == "__main__":
    # host=0.0.0.0 để container bên ngoài truy cập được
    app.run(host="0.0.0.0", port=5000, debug=False)
