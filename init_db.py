from dotenv import load_dotenv
load_dotenv()
from app import app, db, Category, Movie, slugify

with app.app_context():
    db.create_all()
    for n in ["عاشقانه", "درام", "معمایی", "اکشن", "ترسناک", "کمدی"]:
        if not Category.query.filter_by(name=n).first():
            db.session.add(Category(name=n, slug=slugify(n)))
    db.session.commit()
    print("آماده است.")
