from os import path, environ
basedir = path.abspath(path.dirname(__file__))

class Config(object):
    SECRET_KEY = environ.get('SECRET_KEY')
    SQLALCHEMY_DATABASE_URI = environ.get('DATABASE_URL') or 'sqlite:///' + path.join(basedir, 'app.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    HARDENING_ENABLED = environ.get('HARDENING', 'on').lower() != 'off'
    LOCKOUT_THRESHOLD = int(environ.get('LOCKOUT_THRESHOLD', 5))
    LOCKOUT_WINDOW_MINUTES = int(environ.get('LOCKOUT_WINDOW_MINUTES', 15))
    LOCKOUT_MINUTES = int(environ.get('LOCKOUT_MINUTES', 15))
    BLOCK_MINUTES_R1 = int(environ.get('BLOCK_MINUTES_R1', 15))
    BLOCK_MINUTES_R2 = int(environ.get('BLOCK_MINUTES_R2', 60))
    BLOCK_MINUTES_R3 = int(environ.get('BLOCK_MINUTES_R3', 60))
    LOCK_MINUTES_R2 = int(environ.get('LOCK_MINUTES_R2', 60))
    RATE_LIMIT_PER_MINUTE = int(environ.get('RATE_LIMIT_PER_MINUTE', 10))
