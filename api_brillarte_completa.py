#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
API Brillarte - Sistema de Autenticación
Adaptada para la base de datos existente del proyecto
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
import bcrypt
import jwt
from datetime import datetime, timedelta
import os

# ============================================================================
# CONFIGURACIÓN
# ============================================================================

class Config:
    SECRET_KEY = 'brillarte-secret-key-2024-super-segura'
    JWT_SECRET_KEY = 'jwt-brillarte-secret-key-2024-super-segura'
    
    # Configuración de base de datos 
    DB_CONFIG = {
        'host': 'localhost',
        'user': 'root',
        'password': 'root',  
        'database': 'pbrillarte',
        'port': 3306
    }

# ============================================================================
# HELPERS Y UTILIDADES
# ============================================================================

class AuthHelper:
    @staticmethod
    def hash_password(password):
        """Encripta una contraseña"""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    @staticmethod
    def verify_password(password, hashed):
        """Verifica una contraseña contra su hash"""
        try:
            return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
        except:
            # Si el hash no es válido, retorna False
            return False
    
    @staticmethod
    def generate_token(user_id, nombre_usuario, email):
        """Genera un token JWT"""
        payload = {
            'user_id': user_id,
            'nombre': nombre_usuario,
            'email': email,
            'exp': datetime.utcnow() + timedelta(hours=24),
            'iat': datetime.utcnow()
        }
        return jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm='HS256')
    
    @staticmethod
    def verify_token(token):
        """Verifica un token JWT"""
        try:
            payload = jwt.decode(token, Config.JWT_SECRET_KEY, algorithms=['HS256'])
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

class Database:
    def __init__(self):
        self.connection = None
    
    def connect(self):
        try:
            self.connection = mysql.connector.connect(**Config.DB_CONFIG)
            print("✅ Conexión a MySQL exitosa")
            return self.connection
        except Error as e:
            print(f"❌ Error al conectar a MySQL: {e}")
            return None
    
    def disconnect(self):
        if self.connection and self.connection.is_connected():
            self.connection.close()
    
    def execute_query(self, query, params=None):
        try:
            cursor = self.connection.cursor(dictionary=True)
            cursor.execute(query, params)
            result = cursor.fetchall()
            cursor.close()
            return result
        except Error as e:
            print(f"❌ Error al ejecutar consulta: {e}")
            return None
    
    def execute_insert(self, query, params=None):
        try:
            cursor = self.connection.cursor()
            cursor.execute(query, params)
            self.connection.commit()
            last_id = cursor.lastrowid
            cursor.close()
            return last_id
        except Error as e:
            print(f"❌ Error al insertar: {e}")
            return None

# ============================================================================
# MODELO DE USUARIO
# ============================================================================

class Usuario:
    def __init__(self):
        self.db = Database()
    
    def create_usuario(self, nombre, email, password, salt=None):
        """Registra un nuevo usuario en la tabla usuarios"""
        if not self.db.connect():
            return None, "Error de conexión a la base de datos"
        
        try:
            # Verificar si el usuario ya existe
            check_query = "SELECT id FROM usuarios WHERE nombre = %s OR email = %s"
            existing = self.db.execute_query(check_query, (nombre, email))
            
            if existing:
                self.db.disconnect()
                return None, "El usuario o email ya existe"
            
            # Encriptar contraseña
            password_hash = AuthHelper.hash_password(password)
            
            # Generar salt si no se proporciona
            if not salt:
                salt = bcrypt.gensalt().decode('utf-8')[:64]  # Ajustar a 64 caracteres
            
            # Insertar nuevo usuario
            insert_query = """
                INSERT INTO usuarios (nombre, email, password_hash, salt) 
                VALUES (%s, %s, %s, %s)
            """
            user_id = self.db.execute_insert(insert_query, (nombre, email, password_hash, salt))
            self.db.disconnect()
            
            if user_id:
                return user_id, "Usuario registrado exitosamente"
            return None, "Error al registrar usuario"
            
        except Exception as e:
            self.db.disconnect()
            return None, f"Error interno: {str(e)}"
    
    def authenticate_usuario(self, nombre_o_email, password):
        """Autentica un usuario usando la tabla usuarios"""
        if not self.db.connect():
            return None, "Error de conexión a la base de datos"
        
        try:
            # Buscar usuario por nombre o email
            query = """
                SELECT id, nombre, email, password_hash, salt 
                FROM usuarios 
                WHERE nombre = %s OR email = %s
            """
            result = self.db.execute_query(query, (nombre_o_email, nombre_o_email))
            self.db.disconnect()
            
            if not result:
                return None, "Usuario no encontrado"
            
            usuario = result[0]
            
            # Verificar contraseña
            if AuthHelper.verify_password(password, usuario['password_hash']):
                token = AuthHelper.generate_token(
                    usuario['id'], 
                    usuario['nombre'], 
                    usuario['email']
                )
                return {
                    'user_id': usuario['id'],
                    'nombre': usuario['nombre'],
                    'email': usuario['email'],
                    'token': token
                }, "Autenticación exitosa"
            
            return None, "Contraseña incorrecta"
            
        except Exception as e:
            self.db.disconnect()
            return None, f"Error interno: {str(e)}"
    
    def get_usuario_by_id(self, user_id):
        """Obtiene información de usuario por ID"""
        if not self.db.connect():
            return None, "Error de conexión a la base de datos"
        
        try:
            query = """
                SELECT id, nombre, email, created_at 
                FROM usuarios 
                WHERE id = %s
            """
            result = self.db.execute_query(query, (user_id,))
            self.db.disconnect()
            
            if result:
                return result[0], "Usuario encontrado"
            return None, "Usuario no encontrado"
            
        except Exception as e:
            self.db.disconnect()
            return None, f"Error interno: {str(e)}"

# ============================================================================
# APLICACIÓN FLASK
# ============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY
CORS(app)

# ============================================================================
# ENDPOINTS
# ============================================================================

@app.route('/api/health', methods=['GET'])
def health_check():
    """Endpoint de verificación de salud"""
    return jsonify({
        'status': 'OK',
        'message': 'API Brillarte funcionando correctamente',
        'version': '2.0.0 - Personalizada',
        'timestamp': datetime.utcnow().isoformat(),
        'database': 'Tabla usuarios personalizada'
    }), 200

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Endpoint para registrar un nuevo usuario"""
    try:
        data = request.get_json()
        
        # Validar datos requeridos
        if not data or not all(k in data for k in ('nombre', 'email', 'password')):
            return jsonify({
                'success': False,
                'message': 'Faltan datos requeridos: nombre, email, password'
            }), 400
        
        nombre = data['nombre'].strip()
        email = data['email'].strip()
        password = data['password']
        salt = data.get('salt')  # Opcional
        
        # Validaciones básicas
        if len(nombre) < 2:
            return jsonify({
                'success': False,
                'message': 'El nombre debe tener al menos 2 caracteres'
            }), 400
        
        if len(password) < 6:
            return jsonify({
                'success': False,
                'message': 'La contraseña debe tener al menos 6 caracteres'
            }), 400
        
        if '@' not in email:
            return jsonify({
                'success': False,
                'message': 'Email inválido'
            }), 400
        
        # Crear usuario
        usuario = Usuario()
        user_id, message = usuario.create_usuario(nombre, email, password, salt)
        
        if user_id:
            return jsonify({
                'success': True,
                'message': message,
                'user_id': user_id,
                'nombre': nombre,
                'email': email
            }), 201
        else:
            return jsonify({
                'success': False,
                'message': message
            }), 400
            
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error interno del servidor: {str(e)}'
        }), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """Endpoint para iniciar sesión"""
    try:
        data = request.get_json()
        
        # Validar datos requeridos
        if not data or not all(k in data for k in ('usuario', 'password')):
            return jsonify({
                'success': False,
                'message': 'Faltan datos requeridos: usuario (nombre o email), password'
            }), 400
        
        usuario_input = data['usuario'].strip()
        password = data['password']
        
        # Autenticar usuario
        usuario = Usuario()
        user_data, message = usuario.authenticate_usuario(usuario_input, password)
        
        if user_data:
            return jsonify({
                'success': True,
                'message': message,
                'data': {
                    'user_id': user_data['user_id'],
                    'nombre': user_data['nombre'],
                    'email': user_data['email'],
                    'token': user_data['token']
                }
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': message
            }), 401
            
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error interno del servidor: {str(e)}'
        }), 500

@app.route('/api/auth/verify-token', methods=['POST'])
def verify_token():
    """Endpoint para verificar un token JWT"""
    try:
        data = request.get_json()
        
        if not data or 'token' not in data:
            return jsonify({
                'success': False,
                'message': 'Token requerido'
            }), 400
        
        payload = AuthHelper.verify_token(data['token'])
        
        if payload:
            return jsonify({
                'success': True,
                'message': 'Token válido',
                'data': {
                    'user_id': payload['user_id'],
                    'nombre': payload['nombre'],
                    'email': payload['email']
                }
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': 'Token inválido o expirado'
            }), 401
            
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error interno del servidor: {str(e)}'
        }), 500

@app.route('/api/usuario/perfil', methods=['POST'])
def get_perfil():
    """Endpoint para obtener perfil de usuario autenticado"""
    try:
        data = request.get_json()
        
        if not data or 'token' not in data:
            return jsonify({
                'success': False,
                'message': 'Token requerido'
            }), 400
        
        # Verificar token
        payload = AuthHelper.verify_token(data['token'])
        if not payload:
            return jsonify({
                'success': False,
                'message': 'Token inválido o expirado'
            }), 401
        
        # Obtener información del usuario
        usuario = Usuario()
        user_data, message = usuario.get_usuario_by_id(payload['user_id'])
        
        if user_data:
            return jsonify({
                'success': True,
                'message': 'Perfil obtenido exitosamente',
                'data': {
                    'id': user_data['id'],
                    'nombre': user_data['nombre'],
                    'email': user_data['email'],
                    'fecha_registro': user_data['created_at'].isoformat() if user_data['created_at'] else None
                }
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': message
            }), 404
            
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error interno del servidor: {str(e)}'
        }), 500

@app.route('/api/test-db', methods=['GET'])
def test_database():
    """Endpoint para probar la conexión a la base de datos"""
    try:
        db = Database()
        if db.connect():
            # Probar consulta a la tabla usuarios
            cursor = db.connection.cursor()
            cursor.execute("SELECT COUNT(*) as total FROM usuarios")
            result = cursor.fetchone()
            cursor.close()
            db.disconnect()
            
            return jsonify({
                'success': True,
                'message': 'Conexión a la base de datos exitosa',
                'total_usuarios': result[0] if result else 0,
                'tabla': 'usuarios'
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': 'Error de conexión a la base de datos'
            }), 500
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error: {str(e)}'
        }), 500

# ============================================================================
# PUNTO DE ENTRADA
# ============================================================================

if __name__ == '__main__':
    print("=" * 70)
    print("🚀 INICIANDO API BRILLARTE ")
    print("=" * 70)
    print(f"📍 URL: http://localhost:5000")
    print(f"🕒 Hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"🗄️  Tabla: usuarios ")
    print("📚 Endpoints disponibles:")
    print("   - GET  /api/health")
    print("   - GET  /api/test-db")
    print("   - POST /api/auth/register")
    print("   - POST /api/auth/login")
    print("   - POST /api/auth/verify-token")
    print("   - POST /api/usuario/perfil")
    print("=" * 70)
    print("⚠️  IMPORTANTE: Configura tu BD en las líneas 29-35")
    print("=" * 70)
    
    try:
        app.run(debug=True, host='0.0.0.0', port=5000)
    except Exception as e:
        print(f"❌ Error al iniciar la aplicación: {e}")
        input("Presiona Enter para salir...")