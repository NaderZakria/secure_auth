from extensions import db

class User(db.Model):
    __tablename__ = 'users'

    id              = db.Column(db.Integer,     primary_key=True)
    username        = db.Column(db.String(50),  nullable=False)
    email           = db.Column(db.String(100), unique=True, nullable=False)
    hashed_password = db.Column(db.LargeBinary, nullable=False)
    role            = db.Column(db.String(20),  nullable=False, default='user')  # admin / manager / user
    otp_secret      = db.Column(db.String(100), nullable=False)
    failed_attempts = db.Column(db.Integer,     default=0)
    is_locked       = db.Column(db.Boolean,     default=False)

    def to_dict(self):
        return {
            "id":       self.id,
            "username": self.username,
            "email":    self.email,
            "role":     self.role,
            "locked":   self.is_locked
        }
