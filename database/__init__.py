# This exposes the DBManager class directly from the 'database' folder
from .db_manager import DBManager

# __all__ tells Python what to export when someone uses 'from database import *'
__all__ = ['DBManager']