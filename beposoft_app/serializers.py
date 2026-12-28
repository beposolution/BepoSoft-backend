from rest_framework import serializers 
from .models import *
from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.db.models import DecimalField, Func, Sum
from datetime import datetime
from django.db.models import F, Sum, FloatField
from django.db.models.functions import Cast
from datetime import date
from bepocart.models import *
from bepocart.serializers import *
from decimal import Decimal, ROUND_HALF_UP


class UserRegistrationSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=True)
    retype_password = serializers.CharField(write_only=True, required=True)
    phone = serializers.CharField(required=True)  # Assuming phone is a required field

    class Meta:
        model = User
        fields = ['name', 'email', 'username', 'password', 'retype_password', 'phone']

    def validate(self, data):
        if data['password'] != data['retype_password']:
            raise serializers.ValidationError("Passwords do not match")
        
        if User.objects.filter(email=data['email']).exists():
            raise serializers.ValidationError("A user with this email already exists")
        
        if User.objects.filter(phone=data['phone']).exists():
            raise serializers.ValidationError("A user with this phone number already exists")
        
        return data
    
    def create(self, validated_data):
        validated_data.pop('retype_password')

        user = User.objects.create(**validated_data)
        
        return user


    

class UserLoginSerializer(serializers.Serializer):
    username = serializers.CharField()
    password = serializers.CharField()

    


class UserSerializer(serializers.ModelSerializer):
    family_id = serializers.IntegerField(source='family.id', read_only=True)
    family_name = serializers.CharField(source='family.name', read_only=True)
    country_code_name = serializers.CharField(source='country_code.country_code', read_only=True)
    # department_name = serializers.CharField(source='department.name', read_only=True)

    class Meta:
        model = User
        fields = [
            'id', 'eid', 'name', 'username', 'email', 'phone',
            'alternate_number', 'password', 'image', 'date_of_birth',
            'allocated_states', 'gender', 'marital_status',
            'driving_license', 'driving_license_exp_date',
            'employment_status', 'designation', 'grade', 'address',
            'state', 'country', 'join_date', 'confirmation_date', 'paid_leaves',
            'termination_date', 'supervisor_id', 'department_id', 'is_manager',
            'warehouse_id', 'country_code', 'signatur_up', 'emergency_contact_name1', 'emergency_contact_number1',
            'approval_status', 'family', 'created_at', 'updated_at',
            'family_id', 'family_name','country_code_name', 'yr_experience',
            'staff_id', 'place', 'emergency_contact_name', 'emergency_contact_number',
            'experience', 'exp_letter', 'previous_company', 'blood_group',
            'education', 'salrary_slip', 'aadhar_no', 'pan_no', 'aadhar_image', 'pan_image'
        ]

    def validate(self, data):
        if User.objects.filter(email=data['email']).exists():
            raise serializers.ValidationError("A user with this email already exists")
        
        if User.objects.filter(phone=data['phone']).exists():
            raise serializers.ValidationError("A user with this phone number already exists")
        
        if User.objects.filter(username=data['username']).exists():
            raise serializers.ValidationError("A user with this username already exists")
        
        return data


class UserUpdateSerilizers(serializers.ModelSerializer):
    family_name = serializers.CharField(source='family.name', read_only=True)
    supervisor_name=serializers.CharField(source='supervisor_id.name',read_only=True)
    department_name=serializers.CharField(source='department_id.name',read_only=True)
    allocated_states_names = serializers.SlugRelatedField(
        many=True,
        read_only=True,
        slug_field='name',
        source='allocated_states'
    )
   
    class Meta:
        model = User
        fields = "__all__"


class UserManagerSerilizers(serializers.ModelSerializer):
    family_name = serializers.CharField(source='family.name', read_only=True)
    supervisor_name=serializers.CharField(source='supervisor_id.name',read_only=True)
    department_name=serializers.CharField(source='department_id.name',read_only=True)
   
    class Meta:
        model = User
        fields = [
            'family_name', 'supervisor_name', 'department_name',
            'id', 'name', 'username', 'email', 'phone',
            'supervisor_id', 'department_id', 'is_manager',
            'warehouse_id', 'family', 'approval_status', 'staff_id'
        ]
   

class StaffSerializer(serializers.ModelSerializer):
    department = serializers.CharField(source='department_id.name', read_only=True)

    class Meta:
        model = User
        fields = ['id','eid','name','department','join_date','phone','email','designation','family','approval_status']


class CustomerTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = CustomerType
        fields = ["id", "type_name"]


class CustomerSerilizers(serializers.ModelSerializer):
    state_name = serializers.CharField(source='State.name', read_only=True)
    manager_name = serializers.CharField(source='User.name', read_only=True)
    
    class Meta:
        model = Customers
        fields = '__all__'
        extra_fields = ['state_name', 'manager_name']  # Add these if you want to keep them
        
    def update(self, instance, validated_data):
        # Handle state and manager updates manually if needed
        state_id = self.context['request'].data.get('state')
        if state_id:
            instance.state_id = state_id
            
        manager_name = self.context['request'].data.get('manager')
        if manager_name:
            # Assuming manager is a User and you need to find by name
            try:
                manager = User.objects.get(name=manager_name)
                instance.manager = manager
            except User.DoesNotExist:
                pass
                
        return super().update(instance, validated_data)
       
        
class CustomerModelSerializer(serializers.ModelSerializer):
    gst = serializers.CharField(required=False, allow_null=True, allow_blank=True)
    gst_confirm = serializers.CharField(required=False, allow_null=True, allow_blank=True)
    customer_type = serializers.PrimaryKeyRelatedField(
        queryset=CustomerType.objects.all(),
        required=False, allow_null=True
    )
    class Meta:
        model = Customers
        fields = [
            'id', 'gst', 'name', 'manager', 
            'phone', 'alt_phone', 'email',
            'address', 'zip_code', 'city', 
            'state', 'comment', 'created_at',
            'customer_type', 'gst_confirm'
        ]

    def validate(self, data):
        
        if Customers.objects.filter(phone=data.get('phone')).exists():
            raise serializers.ValidationError({'phone': 'Phone number is already registered.'})

        return data

    # If you want to handle uniqueness checks during updates, override update() method
    def update(self, instance, validated_data):
        phone = validated_data.get('phone', instance.phone)

        # Start a transaction to ensure atomicity
        with transaction.atomic():
            
            # Check if phone is already registered excluding current instance
            if Customers.objects.filter(phone=phone).exclude(pk=instance.pk).exists():
                raise serializers.ValidationError({'phone': 'Phone number is already registered.'})

            # Perform the update operation
            return super().update(instance, validated_data)


class CustomerModelSerializerView(serializers.ModelSerializer):
    state = serializers.CharField(source='state.name', read_only=True)
    state_id = serializers.IntegerField(source='state.pk', read_only=True)
    manager = serializers.CharField(source ='manager.name',read_only=True)
    family = serializers.CharField(source ='manager.family.pk',read_only=True)
    class Meta:
        model = Customers
        fields = "__all__"

class CustomerModelSerializerLimited(serializers.ModelSerializer):
    family=serializers.CharField(source="manager.family.name")
    family_id = serializers.IntegerField(source="family.id", read_only=True)
    state_name = serializers.CharField(source="state.name")
    customer_type = serializers.CharField(source="customer_type.type_name", read_only=True)

    class Meta:
        model = Customers
        fields = ['id','name', 'email', 'created_at',
                  'manager','family', 'family_id', 'phone',
                  'state_name','customer_type', 'gst']          


class ProductsSerializer(serializers.ModelSerializer):
    family = serializers.PrimaryKeyRelatedField(many=True, queryset=Family.objects.all())
    created_user = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())
    warehouses = serializers.PrimaryKeyRelatedField(queryset=WareHouse.objects.all(), required=False)
  
    class Meta:
        model = Products
        fields = "__all__"
        

class ProductsAddSerializer(serializers.ModelSerializer):
    family = serializers.PrimaryKeyRelatedField(many=True, queryset=Family.objects.all())
    created_user = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())
    warehouses = serializers.PrimaryKeyRelatedField(queryset=WareHouse.objects.all(), required=False)
    product_category = serializers.PrimaryKeyRelatedField(queryset=ProductCategoryModel.objects.all(), required=False)
    class Meta:
        model = Products
        exclude = ["exclude_price"]                 


class CustomerSerilizers(serializers.ModelSerializer):
    state = serializers.CharField(source='state.name', read_only=True)
    manager = serializers.CharField(source ='manager.name',read_only=True)
    customer_type = serializers.CharField(source='customer_type.type_name', read_only=True)

    class Meta :
        model = Customers
        fields = "__all__"

class CustomerOrderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Customers
        fields = ['id','name']

class CustomerEditSerializer(serializers.ModelSerializer):
    class Meta:
        model = Customers
        fields = "__all__"


class SingleProductSerializer(serializers.ModelSerializer):
    class Meta:
        model = SingleProducts
        fields = "__all__"
        
class FamilySerializer(serializers.ModelSerializer):
    class Meta:
        model = Family
        fields = "__all__"
        

class CountryCodeSerializer(serializers.ModelSerializer):
    class Meta:
        model = CountryCode
        fields = ['id', 'country_code', 'country_name']     
        
    
class ProductSingleviewSerializres(serializers.ModelSerializer):
    variantIDs = serializers.SerializerMethodField()
    images = serializers.SerializerMethodField()
    product_category_name = serializers.SerializerMethodField()
    available_stock = serializers.SerializerMethodField()

    class Meta:
        model = Products
        fields = "__all__"

    def get_product_category_name(self, obj):
        """Return category name safely, even if null."""
        return obj.product_category.category_name if obj.product_category else None


    def get_available_stock(self, obj): 
        """ Available stock = total usable stock - locked stock. """ 
        stock = obj.stock or 0 
        locked_stock = obj.locked_stock or 0 

        return stock - locked_stock

    def get_variantIDs(self, obj):
        """
        If the product is a variant, return all variants for the same groupID,
        ensuring the current product is not included and preventing duplicates.
        """
        if obj.type == 'variant':  # Check if the product is a variant
            # Filter products with the same groupID but exclude the current product
            variants = Products.objects.filter(groupID=obj.groupID).exclude(id=obj.id)
            
            # Track unique attributes to avoid duplicates
            seen_attributes = set()
            variant_list = []

            for variant in variants:
                if variant.image:
                    selected_image = variant.image.url  # Use the updated image directly
                else:
                    # Fetch images for each variant from SingleProducts
                    variant_images = SingleProducts.objects.filter(product=variant.pk)
                    image_urls = [img.image.url for img in variant_images if img.image]

                    # Use first image from SingleProducts if no variant image is set
                    selected_image = image_urls[0] if image_urls else None  


               

                if variant.name not in seen_attributes:
                    seen_attributes.add(variant.name)

                    stock = variant.stock or 0 
                    locked_stock = variant.locked_stock or 0

                    variant_list.append({
                        "id": variant.pk,
                        "groupID": variant.groupID,
                        "name": variant.name if variant.name else None,  
                        "stock": variant.stock,
                        "partially_damaged_stock": variant.partially_damaged_stock,
                        "liquidation_stock": variant.liquidation_stock,
                        "damaged_stock": variant.damaged_stock,
                        "locked_stock":variant.locked_stock,
                        "available_stock": stock - locked_stock,
                        
                        "image": selected_image, # Image URL handling
                        "color":variant.color if variant.color else None,
                        "size": variant.size if variant.size else None,
                        "selling_price": variant.selling_price , # Selling price field
                        "retail_price": variant.retail_price,  
                        "tax": variant.tax,
                        "created_user":variant.created_user.name,
                        "approval_status":variant.approval_status,

                        "product_category_id": variant.product_category.id if variant.product_category else None,
                        "product_category_name": variant.product_category.category_name if variant.product_category else None,
                        
                    })

            return variant_list
        return [] 
    
    def get_images(self, obj):
        """Fetch images dynamically using related_name."""
        return [img.image.url for img in obj.images.all()]  
    





class GETProductSingleviewSerializres(serializers.ModelSerializer):
    variantIDs = serializers.SerializerMethodField()
    images = serializers.SerializerMethodField()
    product_category_name = serializers.SerializerMethodField()

    class Meta:
        model = Products
        fields = "__all__"

    def get_product_category_name(self, obj):
        """Return category name safely, even if null."""
        return obj.product_category.category_name if obj.product_category else None

    def get_variantIDs(self, obj):
        """
        Return variants for the same groupID.
        The main product is always the first product by id inside the groupID.
        The main product should not be shown inside variantIDs.
        """

        if not obj.groupID:
            return []

        main_product = Products.objects.filter(
            groupID=obj.groupID
        ).order_by("id").first()

        if not main_product:
            return []

        variants = Products.objects.filter(
            groupID=obj.groupID
        ).exclude(
            id=main_product.id
        ).order_by("id")

        variant_list = []

        for variant in variants:
            if variant.image:
                selected_image = variant.image.url
            else:
                variant_images = SingleProducts.objects.filter(product=variant.pk)
                image_urls = [img.image.url for img in variant_images if img.image]
                selected_image = image_urls[0] if image_urls else None

            variant_list.append({
                "id": variant.pk,
                "groupID": variant.groupID,
                "name": variant.name if variant.name else None,
                "stock": variant.stock,
                "locked_stock": variant.locked_stock,
                "image": selected_image,
                "color": variant.color if variant.color else None,
                "size": variant.size if variant.size else None,
                "selling_price": variant.selling_price,
                "retail_price": variant.retail_price,
                "created_user": variant.created_user.name if variant.created_user else None,
                "approval_status": variant.approval_status,
                "product_category_id": variant.product_category.id if variant.product_category else None,
                "product_category_name": variant.product_category.category_name if variant.product_category else None,
            })

        return variant_list
    
    def get_images(self, obj):
        """Fetch images dynamically using related_name."""
        return [img.image.url for img in obj.images.all()]  
    

    
        

class ProductSerializerView(serializers.ModelSerializer):
    variantIDs = serializers.SerializerMethodField()
    images = serializers.SerializerMethodField()  # Fetch images dynamically

    warehouse_name = serializers.CharField(source='warehouse.name', read_only=True)
    

    class Meta:
        model = Products
        fields = "__all__"

    def to_representation(self, instance):
        data = super().to_representation(instance)

    # Fetch the main product with the same groupID
        main_product = Products.objects.filter(groupID=instance.groupID).order_by('id').first()


        if instance.type == 'variant' and main_product:
            if not data.get('landing_cost'):
                data['landing_cost'] = main_product.landing_cost
            if not data.get('retail_price'):
                data['retail_price'] = main_product.retail_price
            if not data.get('hsn_code'):
                data['hsn_code'] = main_product.hsn_code 
        data['warehouse_name'] = instance.warehouse.name if instance.warehouse else (
        main_product.warehouse.name if main_product and main_product.warehouse else None
    )          

        return data      

   

    
       
       
    
    
    def get_variantIDs(self, obj):
        

        """
        Fetch variant details for the same groupID, including images.
        """
        main_product = Products.objects.filter(groupID=obj.groupID).order_by('id').first()

        if main_product:  # Ensure correct check for 'variant'
            variants = Products.objects.filter(groupID=obj.groupID)
            variant_list = []
            for variant in variants:
                # If the product itself has an updated image, use it.
                if variant.image:
                    selected_image = variant.image.url  
                else:
                    # Fetch images for each variant from SingleProducts
                    variant_images = SingleProducts.objects.filter(product=variant.pk)
                    image_urls = [img.image.url for img in variant_images if img.image]

                    # Use the first available image from SingleProducts if product.image is missing
                    selected_image = image_urls[0] if image_urls else None 

                hsn_code = variant.hsn_code if variant.hsn_code and variant.hsn_code.strip() else main_product.hsn_code
                
            

            # ✅ Always inherit Warehouse Name from main product if missing
                warehouse_name = variant.warehouse.name if variant.warehouse else (
                    main_product.warehouse.name if main_product.warehouse else None
                )
                

          
                # Fetch images for each variant
                
                variant_list.append({
                    "id": variant.pk,
                    "groupID": variant.groupID,
                    "name": variant.name,
                    "hsn_code":hsn_code,
                    "image":selected_image,  # Use the first image or None
                    "price": variant.selling_price,
                    "color": variant.color if variant.color else None,
                    "size": variant.size if variant.size else None,
                    "stock": variant.stock,
                    "partially_damaged_stock": variant.partially_damaged_stock,
                    "liquidation_stock": variant.liquidation_stock,
                    "damaged_stock": variant.damaged_stock,
                    "created_user": variant.created_user.name,
                    "warehouse_name": warehouse_name
                    
                   
                })

            return variant_list
        return []
    def get_images(self, obj):
        """Fetch images dynamically using the related name 'images'."""
        return [img.image.url for img in obj.images.all()]  
    

    
class ProductSerializer(serializers.ModelSerializer):
    class Meta:
        model = Products
        fields = "__all__"


class DepartmentSerilizers(serializers.ModelSerializer):
    class Meta :
        model = Departments
        fields = "__all__"



class StateSerializers(serializers.ModelSerializer):
    class Meta:
        model = State
        fields = "__all__"


class DistrictSerializer(serializers.ModelSerializer):
    state_name = serializers.CharField(source='state.name', read_only=True)
    class Meta:
        model = Districts
        fields = "__all__"

class SupervisorSerializerView(serializers.ModelSerializer):
    department = serializers.CharField(source='department.name', read_only=True)
    
    class Meta:
        model = Supervisor
        fields = ["id","name","department"]
        
class SupervisorSerializers(serializers.ModelSerializer):
    class Meta:
        model = Supervisor
        fields = "__all__"

class SupervisorViewSerializers(serializers.ModelSerializer):
    department_name = serializers.CharField(source='department.name', read_only=True)
    class Meta:
        model = Supervisor
        fields = ['id', 'name', 'department', 'department_name']



class MainCategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = MainCategory
        fields = ["id", "name", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]


class ShippingSerializers(serializers.ModelSerializer):
    class Meta:
        model = Shipping
        fields = "__all__"

    def create(self, validated_data):
        created_user = self.context['created_user']
        
        validated_data['created_user'] = created_user
        return Shipping.objects.create(**validated_data)
    
    
    
class ShippingAddressView(serializers.ModelSerializer):
    state = serializers.CharField(source='state.name', read_only=True)
    class Meta:
        model = Shipping
        fields = ["id","name","address","zipcode","email",
                  "city","phone","alt_phone","state"]



class SingleProductsViewSerializer(serializers.ModelSerializer):
    name = serializers.CharField(source="product.name")
    class Meta:
        model = SingleProducts 
        fields = ['id','product','image','name']

    

class SingleProductSerializer(serializers.ModelSerializer):
    class Meta:
        model = SingleProducts
        fields = "__all__"
        
        
class ExistedOrderAddProductsSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrderItem
        fields = "__all__"
        
class OrderItemUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrderItem
        fields = "__all__"
   
class OrderItemSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrderItem
        fields = ['product', 'name', 'description', 'rate', 'tax', 'quantity', 'price']
        

class WarehouseOrderItemSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", default=None)
    order_invoice = serializers.CharField(source="order.invoice", default=None)
    product_image = serializers.ImageField(source="product.image", default=None)
    product_rack = serializers.CharField(source="product.rack_details", default=None)
    class Meta:
        model = WarehouseOrderItem
        fields = "__all__"


class WarehouseOrderSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", default=None)
    warehouses_name = serializers.CharField(source="warehouses.name", default=None)
    receiiver_warehouse_name = serializers.CharField(source="receiiver_warehouse.name", default=None)
    company_name = serializers.CharField(source="company.name", default=None)
    items = WarehouseOrderItemSerializer(many=True, read_only=True)
    class Meta:
        model = WarehouseOrder
        fields = "__all__"

class WarehouseOrderGetSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", default=None)
    warehouses_name = serializers.CharField(source="warehouses.name", default=None)
    receiiver_warehouse_name = serializers.CharField(source="receiiver_warehouse.name", default=None)
    company_name = serializers.CharField(source="company.name", default=None)
    class Meta:
        model = WarehouseOrder
        fields = "__all__"

class OrderSerializer(serializers.ModelSerializer):
    cod_amount = serializers.FloatField(required=False, allow_null=True)
    shipping_mode = serializers.CharField(required=False, allow_blank=True)

    class Meta:
        model = Order
        fields = "__all__"

    # Custom validation to make `cod_amount` not required when `shipping_mode` is provided
    def validate(self, data):
        # If shipping_mode is provided, cod_amount is not required
        if 'shipping_mode' in data and data['shipping_mode'] is not None:
            if 'cod_amount' in data and data['cod_amount'] is None:
                raise serializers.ValidationError({'cod_amount': 'cod_amount cannot be null if shipping_mode is provided.'})
        
        # If cod_amount is provided, ensure shipping_mode can still be optional
        if 'cod_amount' in data and data['cod_amount'] is not None:
            if 'shipping_mode' in data and data['shipping_mode'] is None:
                raise serializers.ValidationError({'shipping_mode': 'shipping_mode cannot be null if cod_amount is provided.'})

        return data
  

class OrderMonthSerializer(serializers.ModelSerializer):
    customer_name = serializers.CharField(source='customer.name')
    customer_id = serializers.CharField(source='customer.id', default=None)
    company_name = serializers.CharField(source='company.name', default=None)
    warehouse_name = serializers.CharField(source='warehouses.name', default=None)
    family_name = serializers.CharField(source='family.name', default=None)
    family_id = serializers.CharField(source='family.id', default=None)
    staff_name = serializers.CharField(source='manage_staff.name', default=None)
    staff_id = serializers.CharField(source='manage_staff.id', default=None)

    class Meta:
        model = Order
        fields = [
            'id', 'invoice', 'order_date', 'status', 'total_amount', 'payment_status',
            'payment_method', 'cod_amount', 'customer_name', 'company_name', 'warehouse_name', 
            'family_name','staff_name','customer_id','family_id','staff_id'
        ]
        


class BankAccountTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = BankAccountType 
        fields = "__all__"

class BankSerializer(serializers.ModelSerializer):
    created_user = serializers.CharField(
        source="created_user.name",
        read_only=True,
        allow_null=True,
        default=None
    )

    company_name = serializers.CharField(
        source="company.name",
        read_only=True,
        allow_null=True,
        default=None
    )

    account_type_name = serializers.CharField(
        source="account_type.account_type",
        read_only=True,
        allow_null=True,
        default=None
    )
    class Meta:
        model = Bank
        fields = "__all__"

class Bankserializers(serializers.ModelSerializer):
    class Meta:
        model = Bank
        fields = ['id', 'name'] 
        
class BankReceiptSerializer(serializers.ModelSerializer):
    created_by_name = serializers.ReadOnlyField(source='created_by.name')
    bank_name = serializers.ReadOnlyField(source='bank.name')
    class Meta:
        model = BankReceipt
        fields = '__all__'
        read_only_fields = ['payment_receipt']

class AdvanceReceiptSerializer(serializers.ModelSerializer):
    customer = serializers.PrimaryKeyRelatedField(queryset=Customers.objects.all(), required=False, allow_null=True)
    bank = serializers.PrimaryKeyRelatedField(queryset=Bank.objects.all())
    created_by = serializers.PrimaryKeyRelatedField(queryset=User.objects.all(), required=False)
    created_by_name = serializers.ReadOnlyField(source='created_by.name')
    bank_name = serializers.ReadOnlyField(source='bank.name')
    customer_name = serializers.ReadOnlyField(source='customer.name')

    class Meta:
        model = AdvanceReceipt
        fields = [
            'id', 'customer', 'amount', 'bank', 'transactionID','payment_receipt',
            'received_at', 'created_by', 'created_by_name', 'remark','customer_name','bank_name'
        ]
        read_only_fields = ['id', 'payment_receipt']

class PaymentRecieptsViewSerializers(serializers.ModelSerializer):
    created_by = serializers.CharField(source="created_by.name")
    bank = serializers.CharField(source="bank.name")
    class Meta :
        model = PaymentReceipt
        fields = '__all__'
        

class OrderItemModelSerializer(serializers.ModelSerializer):
    products = serializers.CharField(source="product.rack_details")
    image=serializers.ImageField(source="product.image")
    name=serializers.CharField(source="product.name")
    actual_price = serializers.SerializerMethodField()
    exclude_price = serializers.SerializerMethodField()
    price_discount = serializers.SerializerMethodField()
  
    class Meta:
        model = OrderItem
        fields = fields = [
            "id",
            "name",
            "order",
            "product",
            "variant",
            "size",
            "description",
            "rate",
            "tax",
            "discount",
            "quantity",
            "actual_price",
            "exclude_price",
            "price_discount",
            "image",
            "products",
            "rack_details",
        ]
    def get_name(self, obj):
        # Check if the product is a single or variant type
        if obj.product.type == "single":
            return obj.product.name
        elif obj.variant:
            return obj.variant.name
        return None
        
    def get_price_discount(self, obj):
        rate = obj.rate or Decimal('0')
        discount = obj.discount or Decimal('0')
        price_discount = max(rate - discount, Decimal('0'))

        return round(price_discount, 2)

        
    from decimal import Decimal

    def get_exclude_price(self, obj):
        rate = obj.rate or Decimal('0')
        discount = obj.discount or Decimal('0')
        tax = obj.product.tax or 0  # tax is likely an integer

        total_price = max(rate - discount, Decimal('0'))
        exclude_price = total_price / (Decimal('1') + (Decimal(tax) / Decimal('100')))

        return round(exclude_price, 2)

    
    def get_actual_price(self, obj):
        # directly use exclude_price
        return self.get_exclude_price(obj)
    

class GSTOrderItemModelSerializer(serializers.ModelSerializer):
    name=serializers.CharField(source="product.name")
    hsn=serializers.CharField(source="product.hsn_code")
    actual_price = serializers.SerializerMethodField()
    exclude_price = serializers.SerializerMethodField()
    price_discount = serializers.SerializerMethodField()
  
    class Meta:
        model = OrderItem
        fields = fields = [
            "id",
            "name",
            "order",
            "product",
            "hsn",
            "rate",
            "tax",
            "discount",
            "quantity",
            "actual_price",
            "exclude_price",
            "price_discount",
        ]
    def get_name(self, obj):
        # Check if the product is a single or variant type
        if obj.product.type == "single":
            return obj.product.name
        elif obj.variant:
            return obj.variant.name
        return None
        
    def get_price_discount(self, obj):
        rate = obj.rate or Decimal('0')
        discount = obj.discount or Decimal('0')
        price_discount = max(rate - discount, Decimal('0'))

        return round(price_discount, 2)

        
    from decimal import Decimal

    def get_exclude_price(self, obj):
        rate = obj.rate or Decimal('0')
        discount = obj.discount or Decimal('0')
        tax = obj.product.tax or 0  # tax is likely an integer

        total_price = max(rate - discount, Decimal('0'))
        exclude_price = total_price / (Decimal('1') + (Decimal(tax) / Decimal('100')))

        return round(exclude_price, 2)

    
    def get_actual_price(self, obj):
        # directly use exclude_price
        return self.get_exclude_price(obj)
    

    
class FamilyOrderWarehouseModelSerilizer(serializers.ModelSerializer):
    class Meta:
        model = Warehousedata
        fields = ['id','box','tracking_id']


# class  WarehousedataSerializer(serializers.ModelSerializer):
#     customer = serializers.CharField(source="order.billing_address.name")
#     phone=serializers.CharField(source="order.billing_address.phone")
#     zip_code=serializers.CharField(source="order.billing_address.zipcode")
#     invoice = serializers.CharField(source="order.invoice")
#     family = serializers.CharField(source="order.family.name")
#     packed_by=serializers.CharField(source="packed_by.name")
#     packed_by_id=serializers.CharField(source="packed_by.id")
#     parcel_service_id=serializers.CharField(source="parcel_service.id")
#     checked_by = serializers.SerializerMethodField()
#     verified_by = serializers.SerializerMethodField()
#     cod_amount=serializers.IntegerField(source="order.cod_amount")
#     order_state = serializers.CharField(source="order.billing_address.state")

#     def get_checked_by(self, obj):
#         return obj.checked_by.name if obj.checked_by is not None else None

#     def get_verified_by(self, obj):
#         return obj.verified_by.name if obj.verified_by is not None else None


#     class Meta:
#         model = Warehousedata
#         fields = [
#             'id', 'box', 'weight', 'length', 'breadth', 'height', 'image','image_before','cod_amount',
#             'parcel_service', 'tracking_id', 'shipping_charge', 'status', 'packed_by_id', 'parcel_service_id',
#             'shipped_date', 'order', 'packed_by','verified_by','checked_by', 'customer','phone','order_state',
#             'zip_code', 'invoice', 'family','actual_weight','parcel_amount','postoffice_date','message_status'
#         ]

#     def to_representation(self, instance):
#         data = super().to_representation(instance)
#         # Handle None for parcel_service
#         data['parcel_service'] = (
#             instance.parcel_service.name if instance.parcel_service else None
#         )
#         return data
        

class WarehousedataSerializer(serializers.ModelSerializer):
    customer = serializers.CharField(source="order.billing_address.name")
    phone = serializers.CharField(source="order.billing_address.phone")
    zip_code = serializers.CharField(source="order.billing_address.zipcode")
    invoice = serializers.CharField(source="order.invoice")
    family = serializers.CharField(source="order.family.name")
    packed_by = serializers.CharField(source="packed_by.name")
    packed_by_id = serializers.CharField(source="packed_by.id")

    parcel_service_id = serializers.SerializerMethodField()
    parcel_service_name = serializers.SerializerMethodField()

    checked_by = serializers.SerializerMethodField()
    verified_by = serializers.SerializerMethodField()

    cod_amount = serializers.IntegerField(source="order.cod_amount")
    box_count = serializers.IntegerField( source="order.box_count",)
    order_state = serializers.CharField(source="order.billing_address.state")

    class Meta:
        model = Warehousedata
        fields = [
            'id', 'box', 'weight', 'length', 'breadth', 'height',
            'image', 'image_before', 'cod_amount', 'box_count',
            'parcel_service_id', 'parcel_service_name',
            'tracking_id', 'shipping_charge', 'status',
            'packed_by_id', 'shipped_date', 'order',
            'packed_by', 'verified_by', 'checked_by',
            'customer', 'phone', 'order_state',
            'zip_code', 'invoice', 'family',
            'actual_weight', 'parcel_amount',
            'postoffice_date', 'message_status'
        ]

    def get_parcel_service_id(self, obj):
        return obj.parcel_service.id if obj.parcel_service else None

    def get_parcel_service_name(self, obj):
        return obj.parcel_service.name if obj.parcel_service else None

    def get_checked_by(self, obj):
        return obj.checked_by.name if obj.checked_by else None

    def get_verified_by(self, obj):
        return obj.verified_by.name if obj.verified_by else None


        
class WarehouseUpdateSerializers(serializers.ModelSerializer):
    class Meta :
        model = Warehousedata
        fields = '__all__'
        

class LedgerSerializers(serializers.ModelSerializer):
    company = serializers.CharField(source="company.name")
    customer_name = serializers.CharField(source="customer.name")

    return_amount = serializers.DecimalField(max_digits=10, decimal_places=2, read_only=True)
    refund_amount = serializers.DecimalField(max_digits=10, decimal_places=2, read_only=True)
    cod_return_amount = serializers.DecimalField(max_digits=10, decimal_places=2, read_only=True)
    exchange_amount = serializers.DecimalField(max_digits=10, decimal_places=2, read_only=True)

    class Meta:
        model = Order
        fields = [
            "id",
            "invoice",
            "company",
            "customer_name",
            "total_amount",
            "return_amount",
            "refund_amount",
            "cod_return_amount",
            "exchange_amount",
            "order_date",
            "status",
        ]


class GRVLedgerSerializer(serializers.ModelSerializer):
    order_id = serializers.IntegerField(source="order.id", read_only=True)
    invoice = serializers.CharField(source="order.invoice", read_only=True)

    class Meta:
        model = GRVModel
        fields = [
            "id",
            "order_id",
            "invoice",
            "product",
            "quantity",
            "price",
            "cod_amount",
            "remark",
            "status",
            "date",
            "time",
            "note",
        ]



class AttributesModelSerializer(serializers.ModelSerializer):
    class Meta:
        model = Attributes
        exclude = ['created_user']

class ProductsListViewSerializers(serializers.ModelSerializer):
    class Meta :
        model = Products
        fields = '__all__'


class ProductAttributeModelSerilizer(serializers.ModelSerializer):
    class Meta:
        model = ProductAttribute
        fields = '__all__'
        
        
        
class BepocartSerializers(serializers.ModelSerializer):
    class Meta :
        model = BeposoftCart
        fields = [f.name for f in BeposoftCart._meta.fields]

        
class BepocartSerializersView(serializers.ModelSerializer):
    name = serializers.CharField(source="product.name")
    tax = serializers.FloatField(source="product.tax")
    image = serializers.ImageField(source="product.image")
    selling_price = serializers.FloatField(source="product.selling_price")
    retail_price = serializers.FloatField(source="product.retail_price")
    stock = serializers.IntegerField(source="product.stock")
    locked_stock = serializers.IntegerField(source="product.locked_stock")
    exclude_price = serializers.SerializerMethodField()
    price = serializers.SerializerMethodField()

  
    class Meta:
        model = BeposoftCart
        fields = [
            "id", "product", "quantity", "discount", "note", "created_at","locked_stock","stock",
            "name", "tax", "exclude_price", "image", "selling_price", "retail_price", "price"
        ]
    def get_price(self, obj):
        if obj.price is not None:
            return obj.price
        # Get the user and check if their designation is 'BDO' or 'BDM'
        user = obj.user
        if user.designation in ['BDO', 'BDM']:
            return obj.product.selling_price  # If designation is BDO or BDM, return the selling price
        return obj.product.retail_price
    
    def get_exclude_price(self, obj):
        selling_price = obj.product.selling_price or 0
        discount = obj.discount or 0
        tax = obj.product.tax or 0

        total_price = max(selling_price - discount, 0)
        exclude_price = total_price / (1 + (tax / 100))

        return round(exclude_price, 2) 
    



class PaymentRecieptSerializers(serializers.ModelSerializer):
    created_by_name = serializers.ReadOnlyField(source='created_by.name')
    bank_name = serializers.ReadOnlyField(source='bank.name')
    customer_name = serializers.ReadOnlyField(source='customer.name')
    order_name = serializers.ReadOnlyField(source='order.invoice')
    class Meta :
        model = PaymentReceipt
        fields = '__all__'




class PerfomaInvoiceOrderSerializers(serializers.ModelSerializer):
    warehouse_id = serializers.IntegerField(write_only=True) 
    class Meta :
        model = PerfomaInvoiceOrder
        fields = ["manage_staff", "company", "customer", "invoice", "billing_address","parcel_note",
                  "shipping_mode", "code_charge","order_date", "family", "state", "status", "total_amount",
                   "shipping_charge","note", "warehouse_id"]  # Include warehouse_id

    def create(self, validated_data):
        # Extract the warehouse_id from the validated data
        warehouse_id = validated_data.pop("warehouse_id")
        
        # Create the order object first
        order = super().create(validated_data)
        
        # Now link the warehouse to the order using the warehouse_id
        warehouse = WareHouse.objects.get(id=warehouse_id)
        order.warehouses_obj = warehouse
        order.save()

        return order
          


class CallLogSerializer(serializers.ModelSerializer):
    created_by = serializers.PrimaryKeyRelatedField(queryset=User.objects.all())

    class Meta:
        model = CallLog
        fields = '__all__'

        
class PerfomaInvoiceProducts(serializers.ModelSerializer):
    images =  serializers.ImageField(source="product.image")
    name = serializers.CharField(source="product.name")
    actual_price = serializers.SerializerMethodField()
    exclude_price = serializers.SerializerMethodField()
    
    class Meta:
        model = PerfomaInvoiceOrderItem
        fields = "__all__"
        
        

    
    def get_actual_price(self, obj):
        # Calculate the actual price based on the product type
        return int(obj.product.selling_price) if obj.product.selling_price is not None else None
    
    def get_exclude_price(self, obj):
        return int(obj.product.exclude_price) if obj.product.exclude_price is not None else None



class PerformaPaymentSlipSerializer(serializers.ModelSerializer):

    uploaded_by_name = serializers.CharField(source="uploaded_by.name", read_only=True, allow_null=True)

    class Meta:
        model = PerformaPaymentSlip

        fields = [
            "id",
            "proforma",
            "file",
            "uploaded_by",
            "uploaded_by_name",
            "uploaded_at",
        ]

        read_only_fields = [
            "id",
            "uploaded_by",
            "uploaded_by_name",
            "uploaded_at",
        ]


class PerformaOrderListSerilaizer(serializers.ModelSerializer):
    customermame=serializers.CharField(source="customer.name",read_only=True)
    staffname=serializers.CharField(source="manage_staff.name",read_only=True) 
    payment_slips = PerformaPaymentSlipSerializer(many=True, read_only=True)
    
    class Meta:
        model=PerfomaInvoiceOrder
        fields='__all__'    

    
        
class PerfomaInvoiceProductsSerializers(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.id")
    manage_staff_name=serializers.CharField(source="manage_staff.name")
    family = serializers.CharField(source="family.id")
    familyname=serializers.CharField(source="family.name")
 
    billing_address = ShippingAddressView(read_only=True)
    customer = CustomerSerilizers(read_only=True)
    payment_slips = PerformaPaymentSlipSerializer(many=True, read_only=True)
    payment_receipts =  PaymentRecieptsViewSerializers(many=True,read_only=True)
    customerID = serializers.IntegerField(source="customer.pk")
    perfoma_items = PerfomaInvoiceProducts(many=True,read_only=True)
    company_name=serializers.CharField(source="company.name")
    warehouse_id = serializers.IntegerField(source="warehouses_obj.id", read_only=True)
    class Meta:
        model = PerfomaInvoiceOrder
        fields = ["id","manage_staff","manage_staff_name","company","company_name","customer",
                  "invoice","billing_address",
                  "shipping_mode","code_charge","order_date","family","familyname",
                  "state","status","total_amount",
                  "payment_receipts","payment_slips", "note","parcel_note",
                  "shipping_charge","customerID","perfoma_items","warehouse_id"]
    def to_representation(self, instance):
        # Add manage_staff_designation to the context of nested serializers
        self.context["manage_staff_designation"] = instance.manage_staff.designation
        return super().to_representation(instance)    

        

class CompanyDetailsSerializer(serializers.ModelSerializer):
    class Meta:
        model = Company
        fields = "__all__"
        
        


class WarehouseSerializer(serializers.ModelSerializer):
    class Meta:
        model = Warehousedata
        fields=['box','parcel_service','tracking_id']


class OrderDetailSerializer(serializers.ModelSerializer):
    customer_name = serializers.CharField(source='customer.name', read_only=True)  
    staff_name = serializers.CharField(source='manage_staff.name', read_only=True) 
    family_name=serializers.CharField(source='family.name',read_only=True)
    warehouse=WarehouseSerializer(many=True,read_only=True)
    state = serializers.CharField(source='state.name', read_only=True) 
    recived_payment = PaymentRecieptSerializers(many=True,read_only=True)

    
    class Meta:
        model = Order
        fields = "__all__"

class PaymentReceiptSerializer(serializers.ModelSerializer):
    class Meta:
        model = PaymentReceipt
        fields = ['amount']       
        
class AdvancePaymentReceiptSerializer(serializers.ModelSerializer):
    order = serializers.PrimaryKeyRelatedField(queryset=Order.objects.all(), required=False, allow_null=True)
    customer = serializers.PrimaryKeyRelatedField(queryset=Customers.objects.all(), required=True)
    bank = serializers.PrimaryKeyRelatedField(queryset=Bank.objects.all(), required=True)
    created_by = serializers.PrimaryKeyRelatedField(queryset=User.objects.all(), required=True)

    class Meta:
        model = PaymentReceipt
        fields = [
            'id', 'order', 'customer', 'amount', 'bank', 'transactionID',
            'received_at', 'created_by', 'remark'
        ]
        read_only_fields = ['id']

    def create(self, validated_data):
        # If `order` not provided, you can set to None or implement default logic here
        if 'order' not in validated_data:
            validated_data['order'] = None  # Only if model allows null=True for order
        return super().create(validated_data)


class OrderPaymentSerializer(serializers.ModelSerializer):
    recived_payment = PaymentReceiptSerializer(many=True)
    total_paid = serializers.SerializerMethodField()

    class Meta:
        model = Order
        fields = ['id', 'invoice', 'order_date', 'payment_status', 'status',
                  'recived_payment', 'manage_staff', 'customer', 'total_paid']

    def get_total_paid(self, obj):
        try:
            return obj.recived_payment.annotate(
                amount_decimal=Func(
                    F('amount'),
                    function='CAST',
                    template='%(function)s(%(expressions)s AS DECIMAL)',
                    output_field=DecimalField()
                )
            ).aggregate(total_paid=Sum('amount_decimal'))['total_paid'] or 0
        except Exception as e:
            return f"Error: {str(e)}"
    
class PaymentReceiptSerializerView(serializers.ModelSerializer):
    bankname=serializers.CharField(source="bank.name")
    invoice=serializers.CharField(source="order.invoice")
    customer=serializers.CharField(source="customer.name")
    created_by=serializers.CharField(source="created_by.name")
    class Meta:
        model = PaymentReceipt
        fields = ["id","payment_receipt","amount","transactionID","received_at","remark","order","customer","bank","invoice","created_by","bankname"]



        
    
class WarehouseDetailSerializer(serializers.ModelSerializer):
    class Meta:
        model = WareHouse
        fields = "__all__"  


class WarehouseDataSerializer(serializers.ModelSerializer):
    parcel_service_name = serializers.CharField(source="parcel_service.name", read_only=True)

    class Meta:
        model = Warehousedata
        fields = [
            "box", "tracking_id",
            "parcel_service", "parcel_service_name"
        ]
        

class TrackingWarehouseDataSerializer(serializers.ModelSerializer):
    volume_weight = serializers.SerializerMethodField()
    average = serializers.SerializerMethodField()
    parcel_service = serializers.CharField(source="parcel_service.name", read_only=True)

    class Meta:
        model = Warehousedata
        fields = [
            "box", "tracking_id", 
            "parcel_amount", "parcel_service",
            "actual_weight", "weight",
            "length", "breadth", "height",
            "postoffice_date", "shipped_date",
            "volume_weight", "average",
        ]

    def get_volume_weight(self, obj):
        try:
            length = float(obj.length)
            breadth = float(obj.breadth)
            height = float(obj.height)
            return round((length * breadth * height) / 6000, 2)
        except (TypeError, ValueError):
            return None

    def get_average(self, obj):
        try:
            parcel_amount = float(obj.parcel_amount)
            actual_weight = float(obj.actual_weight)
            if actual_weight == 0:
                return None
            return round(parcel_amount / (actual_weight / 1000), 2)
        except Exception as e:
            return None



class OrderdetailsSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", read_only=True)
    staffID = serializers.CharField(source="manage_staff.pk", read_only=True)
    family = serializers.CharField(source="family.name", read_only=True)
    billing_address = ShippingAddressView(read_only=True)
    customer = CustomerOrderSerializer(read_only=True)
    customerID = serializers.IntegerField(source="customer.pk", read_only=True)
    state = serializers.CharField(source="state.name", read_only=True)
    company = serializers.CharField(source="company.name", read_only=True)
    total_taxable_value = serializers.SerializerMethodField()
    total_tax_amount = serializers.SerializerMethodField()

    warehouse_data = WarehouseDataSerializer(source="warehouse", many=True, read_only=True)

    class Meta:
        model = Order
        fields = "__all__"
        extra_fields = ['warehouse_data'] 

    def get_total_taxable_value(self, obj):

        total_taxable = Decimal("0")

        for item in obj.items.all():
            rate = item.rate or Decimal("0")
            discount = item.discount or Decimal("0")
            quantity = item.quantity or 0
            tax = Decimal(str(item.tax or 0))

            net_rate = max(Decimal("0"), rate - discount)
            gross_amount = net_rate * quantity

            taxable_amount = gross_amount / (
                Decimal("1") + (tax / Decimal("100"))
            )

            total_taxable += taxable_amount

        return float(
            total_taxable.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )
        )

    def get_total_tax_amount(self, obj):
        total_tax = Decimal("0")

        for item in obj.items.all():
            rate = item.rate or Decimal("0")
            discount = item.discount or Decimal("0")
            quantity = item.quantity or 0
            tax = Decimal(str(item.tax or 0))

            net_rate = max(Decimal("0"), rate - discount)
            gross_amount = net_rate * quantity

            taxable_amount = gross_amount / (
                Decimal("1") + (tax / Decimal("100"))
            )

            tax_amount = gross_amount - taxable_amount
            total_tax += tax_amount

        return float(
            total_tax.quantize(
                Decimal("0.01"),
                rounding=ROUND_HALF_UP
            )
        )


class MyOrderSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", read_only=True)
    manage_staff_id = serializers.IntegerField(source="manage_staff.id", read_only=True)
    customer = serializers.CharField(source="customer.name", read_only=True)
    customer_id = serializers.IntegerField(source="customer.id", read_only=True)

    class Meta:
        model = Order
        fields = ["id", "invoice", "total_amount", "manage_staff", "manage_staff_id", "customer", "customer_id"]


class InvoiceListSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", read_only=True)
    manage_staff_id = serializers.IntegerField(source="manage_staff.id", read_only=True)
    customer_name = serializers.CharField(source="customer.name", read_only=True)
    customer_id = serializers.IntegerField(source="customer.id", read_only=True)
    class Meta:
        model = Order
        fields = ['id','invoice','manage_staff','manage_staff_id','customer_name','customer_id']


class GSTOrderSerializer(serializers.ModelSerializer):
    customerName = serializers.CharField(source="customer.name", read_only=True)
    gst = serializers.CharField(source="customer.gst", read_only=True)
    gst_confirm = serializers.CharField(source="customer.gst_confirm", read_only=True)
    address = serializers.CharField(source="billing_address.state.name", read_only=True)
    items = GSTOrderItemModelSerializer(read_only = True,  many=True)
    class Meta:
        model = Order
        fields = ['id', 'invoice', 'order_date', 'gst_confirm',
                  'total_amount', 'payment_status', 
                  'status', 'customer', 'manage_staff',
                  'customerName', 'gst','items', 'address']

        
        
class TrackingdetailsSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name", read_only=True)
    staffID = serializers.CharField(source="manage_staff.pk", read_only=True)
    family = serializers.CharField(source="family.name", read_only=True)
    customerID = serializers.IntegerField(source="customer.pk", read_only=True)
    customerName = serializers.CharField(source="customer.name", read_only=True)
    state = serializers.CharField(source="state.name", read_only=True)

    warehouse_data = TrackingWarehouseDataSerializer(source="warehouse", many=True, read_only=True)

    class Meta:
        model = Order
        fields = "__all__"
        extra_fields = ['warehouse_data'] 


# class ProductWiseReportSerializer(serializers.ModelSerializer):
#     product_id = serializers.IntegerField(source='product.id')
#     product_name = serializers.CharField(source='product.name')
#     order_id = serializers.IntegerField(source='order.id')
#     invoice = serializers.CharField(source='order.invoice')
#     staff_id = serializers.IntegerField(source='order.manage_staff.id')
#     staff_name = serializers.CharField(source='order.manage_staff.name')
#     staff_family = serializers.CharField(source='order.manage_staff.family.name')
#     allocated_states = serializers.SerializerMethodField()
#     order_date = serializers.CharField(source='order.order_date')
#     order_state = serializers.CharField(source='order.state.name')
#     family_name = serializers.CharField(source='order.family.name')
#     category_name = serializers.CharField(source='product.product_category.category_name')
#     category_id = serializers.CharField(source='product.product_category')

#     class Meta:
#         model = OrderItem
#         fields = [
#             'product_id', 'product_name','quantity',
#             'order_id', 'invoice','order_state',
#             'staff_id', 'staff_name','staff_family',
#             'allocated_states', 'order_date','family_name',
#             'category_name', 'category_id'
#         ]

#     def get_allocated_states(self, obj):
#         return [state.name for state in obj.order.manage_staff.allocated_states.all()]

class ProductWiseReportSerializer(serializers.ModelSerializer):
    product_id = serializers.IntegerField(source='product.id')
    product_name = serializers.CharField(source='product.name')
    order_id = serializers.IntegerField(source='order.id')
    invoice = serializers.CharField(source='order.invoice')
    staff_id = serializers.IntegerField(source='order.manage_staff.id')
    staff_name = serializers.CharField(source='order.manage_staff.name')
    staff_family = serializers.CharField(source='order.manage_staff.family.name')
    allocated_states = serializers.SerializerMethodField()
    order_date = serializers.CharField(source='order.order_date')
    order_state = serializers.CharField(source='order.state.name')
    family_name = serializers.CharField(source='order.family.name')
    category_name = serializers.SerializerMethodField()
    category_id = serializers.SerializerMethodField()

    class Meta:
        model = OrderItem
        fields = [
            'product_id', 'product_name', 'quantity',
            'order_id', 'invoice', 'order_state',
            'staff_id', 'staff_name', 'staff_family',
            'allocated_states', 'order_date', 'family_name',
            'category_name', 'category_id'
        ]

    def get_allocated_states(self, obj):
        return [state.name for state in obj.order.manage_staff.allocated_states.all()]

    def get_category_name(self, obj):
        if obj.product.product_category:
            return obj.product.product_category.category_name
        return None

    def get_category_id(self, obj):
        if obj.product.product_category:
            return obj.product.product_category.id
        return None


class OrderModelSerilizer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name")
    staffID = serializers.CharField(source="manage_staff.pk")
    family = serializers.CharField(source="family.name")
    bank  = BankSerializer(read_only=True)
    billing_address = ShippingAddressView(read_only=True)
    customer = CustomerSerilizers(read_only=True)
    payment_receipts =  PaymentRecieptsViewSerializers(many=True,read_only=True)
    customerID = serializers.IntegerField(source="customer.pk")
    items = OrderItemModelSerializer(read_only = True,  many=True)
    warehouse=WarehousedataSerializer(many=True,read_only=True)
    company = CompanyDetailsSerializer(read_only=True)
    recived_payment = PaymentRecieptsViewSerializers(read_only=True, many=True)
    state = serializers.CharField(source="state.name")

    
    class Meta:
        model = Order
        fields = "__all__"


class OrderPaymentImageSerializer(serializers.ModelSerializer):
    image = serializers.SerializerMethodField()

    class Meta:
        model = OrderPaymentImages
        fields = ["id", "image", "uploaded_at"]

    def get_image(self, obj):
        request = self.context.get("request")
        if obj.image:
            if request:
                return request.build_absolute_uri(obj.image.url)
            return obj.image.url
        return None
        
class FamilyOrderModelSerilizer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name")
    staffID = serializers.CharField(source="manage_staff.pk")
    family = serializers.CharField(source="family.name")
    billing_address = ShippingAddressView(read_only=True)
    customer = serializers.CharField(source="customer.name", read_only=True)
    customer = CustomerOrderSerializer(read_only=True)
    customerID = serializers.IntegerField(source="customer.pk", read_only=True)
    warehouse=FamilyOrderWarehouseModelSerilizer(many=True,read_only=True)
    state = serializers.CharField(source="state.name")
    payment_images = OrderPaymentImageSerializer(many=True, read_only=True)

    
    class Meta:
        model = Order
        fields = "__all__"


class OrderStateWiseSerializer(serializers.ModelSerializer):
    manage_staff = serializers.CharField(source="manage_staff.name")
    staffID = serializers.CharField(source="manage_staff.pk")
    family = serializers.CharField(source="family.name")
    customerID = serializers.IntegerField(source="customer.pk")
    customerName = serializers.CharField(source="customer.name")
    state = serializers.CharField(source="state.name")
    
    class Meta:
        model = Order
        fields = "__all__"


class WarehouseBoxesDataSerializer(serializers.ModelSerializer):
    class Meta:
        model=Warehousedata
        fields = "__all__"
            
       

# class OrderModelSerilizer(serializers.ModelSerializer):
    # manage_staff = serializers.CharField(source="manage_staff.name")
    # family = serializers.CharField(source="family.name")
    # bank  = BankSerializer(read_only=True)
    # billing_address = ShippingAddressView(read_only=True)
    # customer = CustomerSerilizers(read_only=True)
    # payment_receipts =  PaymentRecieptsViewSerializers(many=True,read_only=True)
    # customerID = serializers.IntegerField(source="customer.pk")
    # warehouse_orders=WarehousedataSerializer(many=True,read_only=True)


    # class Meta:
    #     model = Order
    #     fields = ["id","manage_staff","updated_at","company","customer","invoice","billing_address","shipping_mode","code_charge","order_date","family","state","payment_status","status","total_amount","bank","payment_method","payment_receipts","shipping_charge","customerID","warehouse_orders"]

class GRVSerializer(serializers.ModelSerializer):
    customer = serializers.CharField(source="order.customer.name")
    shipping_customer = serializers.CharField(source="order.billing_address.name")
    staff=serializers.CharField(source='order.manage_staff.name')
    invoice = serializers.CharField(source = "order.invoice")
    order_date = serializers.CharField(source="order.order_date")
    family=serializers.IntegerField(source="order.family.id")
    # rack_products = serializers.SerializerMethodField()
    # product_id = serializers.SerializerMethodField()
    rack_products = serializers.JSONField(source='product_id.rack_details', read_only=True)
    parcel_service_name = serializers.SerializerMethodField()
    
    class Meta:
        model=GRVModel
        fields=['order','id','product','family',
                'returnreason','price','quantity',
                'remark','note','status','customer', 'shipping_customer',
                'invoice','staff',"order_date",'date', 'parcel_service_name',
                'time','updated_at','product_id','cod_amount',
                'rack_details','rack_products','selected_racks']
        
    # def get_product_id(self, obj):
    #     return obj.product_id.id if obj.product_id else None
    
    # def get_rack_products(self, obj):
    #     if obj.product_id and obj.product_id.rack_details is not None:
    #         return obj.product_id.rack_details
    #     return [] 
        
    def to_representation(self, instance):
        representation = super().to_representation(instance)
        if 'time' in representation and representation['time']:
            try:
                # Convert stored time into 12-hour format for the response
                time_obj = datetime.strptime(representation['time'], '%H:%M:%S')  # Assuming HH:MM:SS storage format
                representation['time'] = time_obj.strftime('%I:%M %p')  # Convert to hh:mm AM/PM
            except ValueError:
                pass  # Leave the time as-is if parsing fails
        return representation  
        # Customize the output format of the time field

    def get_parcel_service_name(self, obj):
        warehouse_data = obj.order.warehouse.first()
        if warehouse_data and warehouse_data.parcel_service:
            return warehouse_data.parcel_service.name
        return None
           

# class GRVModelSerializer(serializers.ModelSerializer):
#     class Meta:
#         model = GRVModel
#         fields = ['order', 'product', 'returnreason', 'rack_details',
#                   'price', 'quantity', 'remark', 'status','selected_racks', 
#                   'date', 'time', 'note', 'updated_at','product_id']


class GRVModelSerializer(serializers.ModelSerializer):
    # Accept a plain integer for product_id (FK to Products)
    product_id = serializers.PrimaryKeyRelatedField(
        queryset=Products.objects.all(),
        required=False, allow_null=True
    )

    class Meta:
        model = GRVModel
        fields = [
            'order', 'product', 'returnreason', 'rack_details',
            'price', 'quantity', 'remark', 'status', 'selected_racks',
            'date', 'time', 'note', 'updated_at', 'product_id','cod_amount'
        ]
        extra_kwargs = {
            'remark': {'required': False, 'allow_null': True},
            'status': {'required': False, 'allow_null': True},
            'date':   {'required': False, 'allow_null': True},
            'time':   {'required': False, 'allow_null': True},
            'note':   {'required': False, 'allow_null': True},
            'updated_at': {'read_only': True},
            'rack_details': {'required': False},
            'selected_racks': {'required': False},
        }



class StateBaseOrderSerializers(serializers.ModelSerializer):
    waiting_orders = serializers.SerializerMethodField()
    order_date = serializers.SerializerMethodField()

    class Meta:
        model = State
        fields = ['id', 'name', 'order_date', 'waiting_orders']

    def get_waiting_orders(self, obj):
        waiting_statuses = ['Pending', 'Waiting For Confirmation']
        orders = Order.objects.filter(state=obj, status__in=waiting_statuses)
        return OrderSerializer(orders, many=True).data

    def get_order_date(self, obj):
        # Get the order date from the first waiting order
        first_waiting_order = Order.objects.filter(state=obj, status__in=['Pending', 'Waiting For Confirmation']).first()
        if first_waiting_order:
            return first_waiting_order.order_date
        return None
    

class OrderImageSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrderImage
        fields = ['id', 'order', 'image', 'uploaded_at']
        
class OrderPaymentImagesSerializer(serializers.ModelSerializer):
    class Meta:
        model = OrderPaymentImages
        fields = ['id', 'order', 'image', 'uploaded_at']


class WareHouseSerializer(serializers.ModelSerializer):
    invoice=serializers.CharField(source="order.invoice")
    customer=serializers.CharField(source="order.customer.name")
    customer_id=serializers.CharField(source="order.customer.id")
    order_date=serializers.DateTimeField(source="order.order_date")
    volume_weight = serializers.SerializerMethodField()

    class Meta:
        model = Warehousedata
        fields= "__all__"

    def get_volume_weight(self, obj):
        try:
            # Ensure length, breadth, and height are converted to float and not None
            length = float(obj.length) if obj.length else 0
            breadth = float(obj.breadth) if obj.breadth else 0
            height = float(obj.height) if obj.height else 0
            return round((length * breadth * height) / 6000, 2)
        except Exception:
            return None
        



class ExpenseSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExpenseModel
        fields = "__all__"

    def validate(self, data):
        """Ensure EMI payments are linked to a loan."""
        purpose = data.get("purpose_of_payment")
        loan = data.get("loan")

        if purpose and hasattr(purpose, 'name') and purpose.name.lower() == 'emi' and not loan:
            raise serializers.ValidationError({"loan": "EMI payments must be associated with a loan."})

        return data
class ExpenseExpectEmiSerializer(serializers.ModelSerializer):
    
    class Meta:
        model = ExpenseModel
        fields = ['id','company','payed_by','bank',
                  'name','quantity','purpose_of_payment',
                  'amount','expense_date','transaction_id',
                  'description','added_by','expense_type']

class ExpenseGetSerializer(serializers.ModelSerializer):
    emi_name = serializers.CharField(source="loan.emi_name", read_only=True)
    purpose_of_payment_name = serializers.CharField(source="purpose_of_payment.name", read_only=True)
    class Meta:
        model = ExpenseModel
        fields = "__all__" 

class ExpenseSerializerAssest(serializers.ModelSerializer):
    
    class Meta:
        model = ExpenseModel
        fields = ['id','company','category','payed_by','bank',
                  'name','quantity','purpose_of_payment','amount',
                  'expense_date','transaction_id','description',
                  'added_by','asset_types','expense_type']

    

class ExpenseModelsSerializers(serializers.ModelSerializer):
    company = CompanyDetailsSerializer(read_only=True)
    payed_by = UserUpdateSerilizers(read_only=True)
    bank = Bankserializers(read_only=True)
    categoryname = serializers.SerializerMethodField()
    purpose_of_pay = serializers.SerializerMethodField()
    loanname = serializers.SerializerMethodField()

    class Meta:
        model = ExpenseModel
        fields = ['id', 'company', 'categoryname', 'payed_by', 'bank',
                  'purpose_of_payment', 'purpose_of_pay', 'amount',
                  'expense_date', 'transaction_id', 'description','expense_type',
                  'added_by', 'loan', 'name', 'quantity', 'asset_types', 'loanname']

    def get_categoryname(self, obj):
        return obj.category.category_name if obj.category else None

    def get_loanname(self, obj):
        return obj.loan.emi_name if obj.loan else None

    def get_purpose_of_pay(self, obj):
        return obj.purpose_of_payment.name if obj.purpose_of_payment else None

        
        
class ParcalSerializers(serializers.ModelSerializer):
    class Meta:
        model = ParcalService
        fields = "__all__"
        
        
        
class ProductSalesReportSerializer(serializers.ModelSerializer):
    order = serializers.CharField(source="order.invoice")
    product = serializers.CharField(source="product.name")
    total_sold = serializers.SerializerMethodField()
    total_amount = serializers.SerializerMethodField()
    manage_staff = serializers.CharField(source="order.manage_staff.name")
    family = serializers.CharField(source="order.family.name")
    state = serializers.CharField(source="order.state.name")

    class Meta:
        model = OrderItem
        fields = ["order", "product", "total_sold", "total_amount", "manage_staff","family", "state"]

    def get_total_sold(self, obj):
        return obj.quantity  # Assuming `quantity` is the sold quantity

    

    def get_total_amount(self, obj):
        return obj.quantity * obj.rate  # Assuming `rate` is the price per unit



class ProductStockviewSerializres(serializers.ModelSerializer):
    stock = serializers.SerializerMethodField()

    class Meta:
        model = Products
        fields = ["id", "name", "stock", "selling_price","image"]


    def get_stock(self, obj):
        """
        Calculate the total stock for all products with the same groupID,
        including the current product.
        """
        products_in_group = Products.objects.filter(groupID=obj.groupID)
        total_stock = sum(product.stock for product in products_in_group)
        return total_stock

class WarehouseDetailSerializer(serializers.ModelSerializer):
    country = serializers.CharField(source='country_code.country_code', read_only=True)
    class Meta:
        model = WareHouse
        fields = ['id','name','address','location',
                  'country_code','country','unique_id']  
        
class RackDetailsModelSerializer(serializers.ModelSerializer):
    warehouse_name = serializers.CharField(source='warehouse.name', read_only=True)
    column_names = serializers.JSONField(read_only=True)  # Ensures it's not accepted on input

    class Meta:
        model = RackDetailsModel
        fields = ['id', 'warehouse', 
                  'warehouse_name', 'rack_name', 
                  'number_of_columns', 'column_names']
        
        
class ProductCategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = ProductCategoryModel
        fields = '__all__'

class OrderRequestSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source='product.name', read_only=True)
    requested_by_name = serializers.CharField(source='requested_by.name', read_only=True)
    source_warehouse_name = serializers.CharField(source='source_warehouse.name', read_only=True)
    target_warehouse_name = serializers.CharField(source='target_warehouse.name', read_only=True)

    class Meta:
        model = OrderRequest
        fields = ['id', 'product', 'product_name', 'requested_by', 'requested_by_name', 'source_warehouse', 
                  'source_warehouse_name', 'target_warehouse', 'target_warehouse_name', 'quantity', 'status', 
                  'created_at', 'updated_at']
        

class AttendanceSerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(source='staff.name', read_only=True)
    staff_designation = serializers.CharField(source='staff.designation', read_only=True)

    class Meta:
        model = Attendance
        fields = ['id', 'staff', 'staff_name', 'staff_designation', 'date', 'attendance_status']        
        
    def validate_attendance_status(self, value):
        """
        Custom validation for attendance status to ensure it's one of the valid options.
        """
        if value not in ['Present', 'Absent', 'Half Day Leave']:
            raise serializers.ValidationError("Invalid status")
        return value

class UpdateCartPricesSerializer(serializers.ModelSerializer):
    selling_price = serializers.FloatField(required=False)
    retail_price = serializers.FloatField(required=False)

    class Meta:
        model = BeposoftCart
        fields = ['id', 'selling_price', 'retail_price']

    def update(self, instance, validated_data):
        # Update only if prices are provided
        if 'selling_price' in validated_data:
            instance.product.selling_price = validated_data['selling_price']
            instance.product.save()

        if 'retail_price' in validated_data:
            instance.product.retail_price = validated_data['retail_price']
            instance.product.save()

        return instance

class ChoiceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Choices
        fields = ['id', 'name'] 


    

class CompanyExpenseSeriizers(serializers.ModelSerializer):
    purpose_of_payment = ChoiceSerializer()  # Nested serializer

    class Meta :
        model = ExpenseModel
        fields = ['id','amount','expense_date','purpose_of_payment']



class BankbasedReceiptSerializer(serializers.ModelSerializer):
    class Meta:
        model = PaymentReceipt
        fields = ['payment_receipt','amount','received_at']


class RefundReceiptSerializer(serializers.ModelSerializer):
    created_name = serializers.CharField(source='created_by.name', read_only=True)
    customer_name = serializers.CharField(source='customer.name', read_only=True)
    invoice_no = serializers.CharField(source='invoice.invoice', read_only=True)
    bank_name = serializers.CharField(source='bank.name', read_only=True)
    class Meta:
        model = RefundReceipt
        fields = "__all__"
        

class UnifiedPaymentSerializer(serializers.Serializer):
    payment_receipt = serializers.CharField(allow_null=True)
    amount = serializers.DecimalField(max_digits=12, decimal_places=2)
    received_at = serializers.DateField()

class FinanaceReceiptSerializer(serializers.ModelSerializer):
    payments = serializers.SerializerMethodField()
    banks = serializers.SerializerMethodField()  # changed to method field

    class Meta:
        model = Bank
        fields = ['id', 'name', 'account_number', 'open_balance', 'payments', 'banks']

    def get_payments(self, bank):
        from itertools import chain
        from django.db.models import F
        from django.db.models.functions import TruncDate

        payments_qs = bank.payments.all().values(
            'payment_receipt', 'amount', 'received_at'
        )

        advance_qs = bank.advance_receipts.all().values(
            'payment_receipt', 'amount', 'received_at'
        )

        bank_receipt_qs = bank.bank_receipts.all().values(
            'payment_receipt', 'amount', 'received_at'
        )

        # Internal transfers received
        internal_received = InternalTransfer.objects.filter(
            receiver_bank=bank
        ).annotate(
            received_at=TruncDate('created_at')
        ).values(
            'amount',
            'received_at',
            'payment_receipt'
        )

        # COD transfers received
        cod_received = CODTransfer.objects.filter(
            receiver_bank=bank
        ).annotate(
            received_at=TruncDate('created_end')
        ).values(
            'amount',
            'received_at',
            'payment_receipt'
        )

        combined = chain(
            payments_qs,
            advance_qs,
            bank_receipt_qs,
            internal_received,
            cod_received
        )

        return UnifiedPaymentSerializer(combined, many=True).data


    def get_banks(self, bank):
        from django.db.models import F
        from django.db.models.functions import TruncDate

        # Actual expenses
        expenses_qs = ExpenseModel.objects.filter(
            bank=bank
        ).values(
            'id', 'amount', 'expense_date', 'purpose_of_payment'
        )

        # Internal transfers sent
        internal_transfers_qs = InternalTransfer.objects.filter(
            sender_bank=bank
        ).annotate(
            expense_date=TruncDate('created_at')
        ).values(
            'amount',
            'expense_date',
            'transactionID'
        )

        internal_transfers = [
            {
                'id': None,
                'amount': t['amount'],
                'expense_date': t['expense_date'],
                'purpose_of_payment': t['transactionID'],
            }
            for t in internal_transfers_qs
        ]

        # COD transfers sent (NEW)
        cod_transfers_qs = CODTransfer.objects.filter(
            sender_bank=bank
        ).annotate(
            expense_date=TruncDate('created_at')
        ).values(
            'amount',
            'expense_date',
            'payment_receipt'
        )

        cod_transfers = [
            {
                'id': None,
                'amount': t['amount'],
                'expense_date': t['expense_date'],
                'purpose_of_payment': f"COD TRANSFER - {t['payment_receipt']}",
            }
            for t in cod_transfers_qs
        ]

        combined = list(expenses_qs) + internal_transfers + cod_transfers

        return CompanyExpenseSeriizers(combined, many=True).data



    
class InternalTransferSerializer(serializers.ModelSerializer):
    class Meta:
        model = InternalTransfer
        fields = '__all__'
        
class InternalTransferViewSerializer(serializers.ModelSerializer):
    sender_bank_name = serializers.CharField(source='sender_bank.name', read_only=True)
    receiver_bank_name = serializers.CharField(source='receiver_bank.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    
    class Meta:
        model = InternalTransfer
        fields = ['sender_bank','sender_bank_name','receiver_bank','id',
                  'receiver_bank_name','amount','description','created_at',
                  'transactionID','created_by','created_by_name','payment_receipt']
        

class CODTransferSerializer(serializers.ModelSerializer):
    class Meta:
        model = CODTransfer
        fields = '__all__'
        
class CODTransferViewSerializer(serializers.ModelSerializer):
    sender_bank_name = serializers.CharField(source='sender_bank.name', read_only=True)
    receiver_bank_name = serializers.CharField(source='receiver_bank.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    
    class Meta:
        model = CODTransfer
        fields = ['sender_bank','sender_bank_name','receiver_bank','id', 'payment_receipt',
                  'receiver_bank_name','amount','description','created_at',
                  'created_end','transactionID','created_by','created_by_name']



class AttendanceDetailSerializer(serializers.ModelSerializer):
    class Meta:
        model = Attendance
        fields = ["date", "attendance_status"]

class AttendanceAbsenceSerializer(serializers.Serializer):
    staff_id = serializers.IntegerField(source='id')
    staff_name = serializers.CharField(source='name')
    absences = serializers.SerializerMethodField()

    def get_absences(self, obj):
        today = date.today()
        # Filter absences and half-day leaves up to today
        attendance_records = Attendance.objects.filter(
            staff=obj, 
            date__lte=today, 
            attendance_status__in=["Absent", "Half Day Leave"]
        ).order_by("date")

        # Serialize the filtered attendance records
        return AttendanceDetailSerializer(attendance_records, many=True).data    


class DataLogCreateSerializer(serializers.ModelSerializer):
    """
    Frontend supplies audit evidence.

    Server manages:
    - user
    - created_at
    """

    class Meta:
        model = DataLog

        fields = [
            'order',
            'before_data',
            'after_data',

            # Network
            'ip_address',

            # Device
            'device_id',
            'device_name',
            'platform',
            'app_version',

            # Location
            'latitude',
            'longitude',
            'location_accuracy',
            'location_captured_at',
            'location_name',
            'street',
            'sub_locality',
            'locality',
            'district',
            'state',
            'postal_code',
            'country',
            'country_code',
        ]

        extra_kwargs = {
            'order': {
                'required': False,
                'allow_null': True,
            },

            'before_data': {
                'required': False,
            },

            'after_data': {
                'required': False,
            },

            'ip_address': {
                'required': False,
                'allow_null': True,
            },

            'device_id': {
                'required': False,
                'allow_null': True,
            },

            'device_name': {
                'required': False,
                'allow_null': True,
            },

            'platform': {
                'required': False,
                'allow_null': True,
            },

            'app_version': {
                'required': False,
                'allow_null': True,
            },

            'latitude': {
                'required': False,
                'allow_null': True,
            },

            'longitude': {
                'required': False,
                'allow_null': True,
            },

            'location_accuracy': {
                'required': False,
                'allow_null': True,
            },

            'location_captured_at': {
                'required': False,
                'allow_null': True,
            },
            'location_name': {
                'required': False,
                'allow_null': True,
            },

            'street': {
                'required': False,
                'allow_null': True,
            },

            'sub_locality': {
                'required': False,
                'allow_null': True,
            },

            'locality': {
                'required': False,
                'allow_null': True,
            },

            'district': {
                'required': False,
                'allow_null': True,
            },
            'state': {
                'required': False,
                'allow_null': True,
            },

            'postal_code': {
                'required': False,
                'allow_null': True,
            },

            'country': {
                'required': False,
                'allow_null': True,
            },

            'country_code': {
                'required': False,
                'allow_null': True,
            },
        }


class DataLogViewSerializer(serializers.ModelSerializer):

    user_name = serializers.CharField(
        source='user.name',
        read_only=True
    )

    order_name = serializers.CharField(
        source='order.invoice',
        read_only=True
    )

    class Meta:
        model = DataLog
        fields = '__all__'


class ProductDateWiseReportSerializer(serializers.ModelSerializer):
    order_date = serializers.CharField(source='order.order_date', read_only=True)
    product_name = serializers.CharField(source='product.name', read_only=True)
    product_stock = serializers.CharField(source='product.stock', read_only=True)
    order_status = serializers.CharField(source='order.status', read_only=True)
    total_amount = serializers.SerializerMethodField()

    class Meta:
        model = OrderItem
        fields = ['id', 'quantity','rate','discount',
                  'order_date','product','order', 'order_status',
                  'product_name','product_stock','total_amount']
    
    def get_total_amount(self, obj):
        """(rate - discount) * quantity"""
        rate = obj.rate or 0
        discount = obj.discount or 0
        qty = obj.quantity or 0
        return round((rate - discount) * qty, 2)
    

class ContactInfoSerializer(serializers.ModelSerializer):
    state_name = serializers.CharField(source='state.name', read_only=True)
    state_id = serializers.CharField(source='state.id', read_only=True)
    country_name = serializers.CharField(source='state.country.name', read_only=True)
    country_code = serializers.CharField(source='state.country.code', read_only=True)
    country_id = serializers.CharField(source='state.country.id', read_only=True)
    created = serializers.CharField(source='created_by.name', read_only=True)
    district = serializers.CharField(source='district.name', read_only=True)
    class Meta:
        model = ContactInfo
        fields = "__all__"
        read_only_fields = ['created_by']

class CallReportSerializer(serializers.ModelSerializer):
    created_by_name = serializers.CharField(source = 'created_by.name', read_only=True)
    created_by_designation = serializers.CharField(source = 'created_by.designation', read_only=True)
    created_by_department_id = serializers.CharField(source = 'created_by.department_id.id', read_only=True)
    created_by_department_name = serializers.CharField(source = 'created_by.department_id.name', read_only=True)
    state_id = serializers.CharField(source = 'Customer.state.id', read_only=True)
    state = serializers.CharField(source = 'Customer.state.name', read_only=True)
    class Meta:
        model = CallReport
        fields = "__all__"
        read_only_fields = ["created_by", "created_at"]

class CallReportSortingSerializer(serializers.ModelSerializer):
    customer_first_name = serializers.CharField(source='Customer.first_name', read_only=True)
    customer_last_name = serializers.CharField(source='Customer.last_name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    state = serializers.CharField(source='Customer.state', read_only=True)
    state_name = serializers.CharField(source='Customer.state.name', read_only=True)
    country = serializers.CharField(source='Customer.state.country', read_only=True)
    country_name = serializers.CharField(source='Customer.state.country.name', read_only=True)
    class Meta:
        model = CallReport
        fields = '__all__'


class StaffCallSummarySerializer(serializers.Serializer):
    staff_id = serializers.IntegerField()
    staff_name = serializers.CharField()
    productive_calls = serializers.IntegerField()
    active_calls = serializers.IntegerField()
    total_calls = serializers.IntegerField()
    productive_call_duration = serializers.CharField()
    active_call_duration = serializers.CharField()
    total_call_duration = serializers.CharField()
    total_amount = serializers.FloatField()


class StateCallSummarySerializer(serializers.Serializer):
    state_id = serializers.IntegerField()
    state_name = serializers.CharField()
    active_calls = serializers.IntegerField()
    productive_calls = serializers.IntegerField()
    total_calls = serializers.IntegerField()
    active_call_duration = serializers.CharField()
    productive_call_duration = serializers.CharField()
    total_call_duration = serializers.CharField()
    total_amount = serializers.FloatField()
    

class QuestionnaireSerializer(serializers.ModelSerializer):
    family_name = serializers.CharField(source='family.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    class Meta:
        model = Questionnaire
        fields = "__all__"
        read_only_fields = ('created_by',)


class AnswersSerializer(serializers.ModelSerializer):
    question_name = serializers.CharField(source='question.questions', read_only=True)
    family_name = serializers.CharField(source='family.name', read_only=True)
    added_by_name = serializers.CharField(source='added_by.name', read_only=True)
    customer_name = serializers.CharField(source='customer.name', read_only=True)
    class Meta:
        model = Answers
        fields = "__all__"
        read_only_fields = ('added_by',)


class StaffOrderUpdateItemSerializer(serializers.ModelSerializer):
    category_name = serializers.CharField(source='category.category_name', read_only=True)
    class Meta:
        model = StaffOrderUpdateItem
        fields = ['category', 'quantity', 'invoice', 'volume', 'note1', 'description1', 'category_name']


class StaffOrderUpdateSerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(source='staff.name', read_only=True)
    customer_name = serializers.CharField(source='customer.name', read_only=True)
    customer_state = serializers.CharField(source='customer.state.name', read_only=True)
    items = StaffOrderUpdateItemSerializer(many=True)

    class Meta:
        model = StaffOrderUpdate
        fields = ['id', 'staff', 'customer', 'note', 'description', 'date',
                  'items', 'staff_name', 'customer_name', 'customer_state']
        extra_kwargs = {
            'staff': {'required': False},
        }

    def create(self, validated_data):
        items_data = validated_data.pop('items')
        parent = StaffOrderUpdate.objects.create(**validated_data)

        for item in items_data:
            StaffOrderUpdateItem.objects.create(parent=parent, **item)

        return parent

    def update(self, instance, validated_data):

        if "items" not in validated_data:
            raise serializers.ValidationError({"items": "This field is required."})

        StaffOrderUpdateItem.objects.filter(parent=instance).delete()

        items_data = validated_data.pop('items')

        instance.customer = validated_data.get('customer', instance.customer)
        instance.note = validated_data.get('note', instance.note)
        instance.description = validated_data.get('description', instance.description)
        instance.save()

        for item in items_data:
            StaffOrderUpdateItem.objects.create(parent=instance, **item)

        return instance


class OrderCODSplitUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Order
        fields = ["box_count"]

    def validate_box_count(self, value):
        if value <= 0:
            raise serializers.ValidationError("Box count must be greater than zero.")
        return value


class AdvanceAmountTransferImageSerializer(serializers.ModelSerializer):
    class Meta:
        model = AdvanceAmountTransferImage
        fields = ["id", "image", "uploaded_at"]


class AdvanceAmountTransferSerializer(serializers.ModelSerializer):
    amount_transfer_images = AdvanceAmountTransferImageSerializer(many=True, read_only=True)
    send_from_name = serializers.CharField(source="send_from.name", read_only=True)
    send_to_name = serializers.CharField(source="send_to.name", read_only=True)
    created_by_name = serializers.CharField(source="created_by.name", read_only=True)

    class Meta:
        model = AdvanceAmountTransfer
        fields = [
            "id", "send_from", "send_from_name",
            "send_to", "send_to_name", "amount",
            "note", "date", "created_by",
            "created_by_name", "created_at",
            "updated_at", "amount_transfer_images",
        ]
        read_only_fields = ["created_by", "created_at", "updated_at"]


# sales team management serializers

class SalesTeamCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = SalesTeam
        fields = "__all__"

class SalesTeamSerializer(serializers.ModelSerializer):
    team_leader_name = serializers.CharField(source='team_leader.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    division_name = serializers.CharField(source='division.name', read_only=True)

    class Meta:
        model = SalesTeam
        fields = [
            'id',
            'name',
            'team_leader',
            'team_leader_name',
            'division',
            'division_name',
            'created_by',
            'created_by_name',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_by', 'created_at', 'updated_at']


class SalesTeamMemberCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = SalesTeamMember
        fields = "__all__"


class SalesTeamMemberSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source='team.name', read_only=True)
    user_name = serializers.CharField(source='user.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)

    class Meta:
        model = SalesTeamMember
        fields = [
            'id',
            'team',
            'team_name',
            'user',
            'user_name',
            'created_by',
            'created_by_name',
            'joined_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_by', 'joined_at', 'updated_at']

    def validate(self, attrs):
        team = attrs.get('team')
        user = attrs.get('user')

        queryset = SalesTeamMember.objects.filter(team=team, user=user)

        if self.instance:
            queryset = queryset.exclude(id=self.instance.id)

        if queryset.exists():
            raise serializers.ValidationError("This user is already added to this team.")

        return attrs


class SalesTeamMemberMiniSerializer(serializers.ModelSerializer):
    user_name = serializers.CharField(source='user.name', read_only=True)

    class Meta:
        model = SalesTeamMember
        fields = ['id', 'user', 'user_name', 'joined_at']


class MySalesTeamListSerializer(serializers.ModelSerializer):
    team_leader_name = serializers.CharField(source='team_leader.name', read_only=True)
    division_name = serializers.CharField(source='division.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    members = SalesTeamMemberMiniSerializer(many=True, read_only=True)

    class Meta:
        model = SalesTeam
        fields = [
            'id',
            'name',
            'team_leader',
            'team_leader_name',
            'division',
            'division_name',
            'created_by',
            'created_by_name',
            'created_at',
            'updated_at',
            'members',
        ]

class MySimpleTeamMembershipSerializer(serializers.ModelSerializer):
    team_id = serializers.IntegerField(source='team.id', read_only=True)
    team_name = serializers.CharField(source='team.name', read_only=True)

    class Meta:
        model = SalesTeamMember
        fields = [
            'team_id',
            'team_name',
            'joined_at',
        ]




class SalesTeamDailyReportSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source='team.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    state_name = serializers.CharField(source='state.name', read_only=True)
    district_name = serializers.CharField(source='district.name', read_only=True)

    class Meta:
        model = SalesTeamDailyReport
        fields = [
            'id',
            'team',
            'team_name',
            'created_by',
            'created_by_name',
            'state',
            'state_name',
            'district',
            'district_name',
            'new_leads',
            'md',
            'sd',
            'unbilled',
            'billed',
            'new_customers',
            'new_conversions',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_by', 'created_at', 'updated_at']



class SalesTeamMemberDailyReportInvoiceItemSerializer(serializers.ModelSerializer):
    product_id = serializers.IntegerField(source='product.id', read_only=True)
    name = serializers.CharField(source='product.name', read_only=True)
    image = serializers.SerializerMethodField()
    quantity = serializers.IntegerField(read_only=True)

    class Meta:
        model = OrderItem
        fields = [
            'product_id',
            'name',
            'image',
            'quantity',
        ]

    def get_image(self, obj):
        request = self.context.get("request")
        if obj.product and obj.product.image:
            try:
                if request:
                    return request.build_absolute_uri(obj.product.image.url)
                return obj.product.image.url
            except Exception:
                return None
        return None



class SalesTeamMemberDailyReportInvoiceSerializer(serializers.ModelSerializer):
    items = SalesTeamMemberDailyReportInvoiceItemSerializer(many=True, read_only=True)
    total_quantity = serializers.SerializerMethodField()
    total_items_count = serializers.SerializerMethodField()
    customer_name = serializers.CharField(source='customer.name', read_only=True)

    class Meta:
        model = Order
        fields = [
            'id',
            'invoice',
            'customer_name',
            'total_amount',
            'payment_status',
            'status',
            'order_date',
            'items',
            'total_quantity',
            'total_items_count',
        ]

    def get_total_quantity(self, obj):
        try:
            return sum(item.quantity or 0 for item in obj.items.all())
        except Exception:
            return 0

    def get_total_items_count(self, obj):
        try:
            return obj.items.count()
        except Exception:
            return 0


class SalesTeamMemberDailyReportSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source='team.name', read_only=True)
    division = serializers.IntegerField(source='team.division.id', read_only=True)
    division_name = serializers.CharField(source='team.division.name', read_only=True)
    state_name = serializers.CharField(source='state.name', read_only=True)
    district_name = serializers.CharField(source='district.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    invoice_number = serializers.CharField(source='invoice.invoice', read_only=True)
    invoice_details = SalesTeamMemberDailyReportInvoiceSerializer(source='invoice', read_only=True)
    customer_name = serializers.SerializerMethodField()
    call_duration_percentage_8hrs = serializers.SerializerMethodField()

    class Meta:
        model = SalesTeamMemberDailyReport
        fields = [
            'id',
            'team',
            'team_name',
            'division',
            'division_name',
            'state',
            'state_name',
            'district',
            'district_name',
            'created_by',
            'created_by_name',
            'invoice',
            'invoice_number',
            'invoice_details',
            'phone',
            'customer_name',
            'call_status',
            'status',
            'call_duration',
            'call_duration_percentage_8hrs',
            'note',
            'created_at',
        ]
        read_only_fields = ['created_by']

    def get_customer_name(self, obj):
        try:
            if obj.invoice and obj.invoice.customer:
                return obj.invoice.customer.name
            return obj.customer_name
        except Exception:
            return obj.customer_name

    def _duration_to_seconds(self, duration):
        try:
            if not duration:
                return 0
            h, m, s = map(int, str(duration).split(":"))
            return h * 3600 + m * 60 + s
        except Exception:
            return 0

    def get_call_duration_percentage_8hrs(self, obj):
        total_seconds = self._duration_to_seconds(obj.call_duration)
        total_minutes = total_seconds / 60

        if total_minutes <= 0:
            return 0.0

        return round((total_minutes / (8 * 60)) * 100, 2)
    



class SalesTeamMemberDailyReportADDSerializer(serializers.ModelSerializer):

    class Meta:
        model = SalesTeamMemberDailyReport
        fields = "__all__"
        read_only_fields = ['created_by']
        

class SalesTeamMemberDailyReportStatusUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = SalesTeamMemberDailyReport
        fields = ['status']

    def validate_status(self, value):
        valid_choices = [choice[0] for choice in SalesTeamMemberDailyReport.STATUS_CHOICES]
        if value not in valid_choices:
            raise serializers.ValidationError(
                f"Invalid status. Allowed values are: {', '.join(valid_choices)}"
            )
        return value



class AttendanceStaffDetailSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    analysis_id = serializers.IntegerField(allow_null=True)
    staff_id = serializers.IntegerField(allow_null=True)
    staff_name = serializers.CharField()
    status = serializers.CharField()
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class AttendanceSummarySerializer(serializers.Serializer):
    present = AttendanceStaffDetailSerializer(many=True)
    absent = AttendanceStaffDetailSerializer(many=True)
    half_day = AttendanceStaffDetailSerializer(many=True)


class SummarySerializer(serializers.Serializer):
    total_bill = serializers.IntegerField()
    total_volume = serializers.FloatField()
    total_call_count = serializers.IntegerField()
    total_call_duration = serializers.FloatField()
    call_duration_average = serializers.FloatField()
    call_duration_percentage_8hrs = serializers.FloatField()
    total_bdo_count = serializers.IntegerField()
    active_count = serializers.IntegerField()
    productive_count = serializers.IntegerField()
    unique_customer_count = serializers.IntegerField()
    report_count = serializers.IntegerField()
    present_count = serializers.IntegerField()
    absent_count = serializers.IntegerField()
    half_day_count = serializers.IntegerField()
    total_team_count = serializers.IntegerField()
    attendance_details = AttendanceSummarySerializer()


class TeamSerializer(serializers.Serializer):
    team_id = serializers.IntegerField()
    team_name = serializers.CharField()
    summary = SummarySerializer()


class HierarchyFamilySerializer(serializers.Serializer):
    family_id = serializers.IntegerField()
    family_name = serializers.CharField()
    summary = SummarySerializer()
    teams = TeamSerializer(many=True)


class FinalHierarchySerializer(serializers.Serializer):
    status = serializers.CharField()
    message = serializers.CharField()
    summary = SummarySerializer()
    families = HierarchyFamilySerializer(many=True)


class FamilyMetricsSerializer(serializers.Serializer):
    total_bill = serializers.FloatField()
    total_volume = serializers.IntegerField()
    total_unbilled = serializers.FloatField(required=False)
    new_customers = serializers.IntegerField(required=False)
    new_conversions = serializers.IntegerField(required=False)
    billing = serializers.IntegerField(required=False)
    volume = serializers.FloatField(required=False)
    hourly_durations = serializers.DictField(required=False)
    total_call_count = serializers.IntegerField()
    total_call_duration = serializers.FloatField()
    call_duration_average = serializers.FloatField()
    call_duration_percentage_8hrs = serializers.FloatField()
    total_bdo_count = serializers.IntegerField()
    active_count = serializers.IntegerField()
    productive_count = serializers.IntegerField()
    unique_customer_count = serializers.IntegerField()
    report_count = serializers.IntegerField()

    present_count = serializers.IntegerField()
    absent_count = serializers.IntegerField()
    half_day_count = serializers.IntegerField()
    total_team_count = serializers.IntegerField()


class FamilyTeamMetricsSerializer(serializers.Serializer):
    team_id = serializers.IntegerField()
    team_name = serializers.CharField()
    summary = FamilyMetricsSerializer()


class FamilyDetailedResponseSerializer(serializers.Serializer):
    status = serializers.CharField()
    message = serializers.CharField()
    family = serializers.DictField()
    summary = FamilyMetricsSerializer()
    teams = FamilyTeamMetricsSerializer(many=True)



class ProductDetailSerializer(serializers.ModelSerializer):
    class Meta:
        model = Products
        fields = [
            "id",
            "name", 
            "image", 
        ]


class OrderItemDetailSerializer(serializers.ModelSerializer):
    product = ProductDetailSerializer(read_only=True)
 

    class Meta:
        model = OrderItem
        fields = [
            "id", "product",  "quantity",
        ]


class CustomerDetailSerializer(serializers.ModelSerializer):
    state = serializers.StringRelatedField()

    class Meta:
        model = Customers
        fields = [
            "id",  "name",  "phone",  
             "state", 
        ]


class InvoiceDetailSerializer(serializers.ModelSerializer):
    
    customer = CustomerDetailSerializer(read_only=True)
    family_id = serializers.IntegerField(source="family.id", read_only=True)
    family_name = serializers.CharField(source="family.name", read_only=True)
    items = OrderItemDetailSerializer(many=True, read_only=True)
    invoice_total = serializers.SerializerMethodField()

    class Meta:
        model = Order
        fields = [
            "id",  "customer", "invoice","family_id", "family_name",
             "order_date", "payment_status", "invoice_total", "items",
        ]

    def get_invoice_total(self, obj):
        try:
            if not obj:
                return 0.0

            return float(round(Decimal(str(obj.total_amount or 0)), 2))
        except:
            return 0.0


class TeamMemberReportSerializer(serializers.ModelSerializer):
    team = serializers.StringRelatedField()
    state = serializers.StringRelatedField()
    district = serializers.StringRelatedField()
    created_by = serializers.StringRelatedField()
    invoice = InvoiceDetailSerializer(read_only=True)
    family_id = serializers.IntegerField(source='created_by.family.id', read_only=True)
    family_name = serializers.CharField(source='created_by.family.name', read_only=True)
    call_duration_minutes = serializers.SerializerMethodField()
    call_duration_percentage_8hrs = serializers.SerializerMethodField()

    class Meta:
        model = SalesTeamMemberDailyReport
        fields = [
            "id",
            "team",
            "state",
            "district",
            "created_by",
            "family_id",
            "family_name",
            "invoice",
            "phone",
            "customer_name",
            "call_status",
            "status",
            "call_duration",
            "call_duration_minutes",
            "call_duration_percentage_8hrs",
            "note",
            "created_at",
            "updated_at",
        ]

    def _duration_to_seconds(self, duration):
        try:
            if not duration:
                return 0
            h, m, s = map(int, duration.split(":"))
            return h * 3600 + m * 60 + s
        except:
            return 0

    def get_call_duration_minutes(self, obj):
        seconds = self._duration_to_seconds(obj.call_duration)
        return round(seconds / 60, 2)

    def get_call_duration_percentage_8hrs(self, obj):
        seconds = self._duration_to_seconds(obj.call_duration)
        minutes = seconds / 60 if seconds else 0
        percentage = (minutes / 480) * 100 if minutes else 0
        return round(percentage, 2)


class TeamMetricsSerializer(serializers.Serializer):
    total_bill = serializers.FloatField()
    total_volume = serializers.IntegerField()
    total_unbilled = serializers.FloatField(required=False)
    new_customers = serializers.IntegerField(required=False)
    new_conversions = serializers.IntegerField(required=False)
    billing = serializers.IntegerField(required=False)
    volume = serializers.FloatField(required=False)
    hourly_durations = serializers.DictField(required=False)
    total_call_count = serializers.IntegerField()
    total_call_duration = serializers.FloatField()
    call_duration_average = serializers.FloatField()
    call_duration_percentage_8hrs = serializers.FloatField()
    total_bdo_count = serializers.IntegerField()
    active_count = serializers.IntegerField()
    productive_count = serializers.IntegerField()
    unique_customer_count = serializers.IntegerField()
    report_count = serializers.IntegerField()

    present_count = serializers.IntegerField()
    absent_count = serializers.IntegerField()
    half_day_count = serializers.IntegerField()
    total_team_count = serializers.IntegerField()


class TeamMemberMetricsSerializer(serializers.Serializer):
    staff_id = serializers.IntegerField()
    staff_name = serializers.CharField()
    summary = TeamMetricsSerializer()
    reports = TeamMemberReportSerializer(many=True)


class TeamDetailedResponseSerializer(serializers.Serializer):
    status = serializers.CharField()
    message = serializers.CharField()
    team = serializers.DictField()
    summary = TeamMetricsSerializer()
    members = TeamMemberMetricsSerializer(many=True)

# Reports and Analytics serializers based on daily sales

class DailySalesReportSerializer(serializers.ModelSerializer):
    class Meta:
        model = DailySalesReport
        fields = "__all__"

    def validate(self, data):
        invoice = data.get("invoice")
        user = data.get("user")

        # Check if invoice already exists for this user
        if DailySalesReport.objects.filter(invoice=invoice, user=user).exists():
            raise serializers.ValidationError({
                "invoice": "This invoice is already added in Daily Sales Report."
            })

        return data


class DailySalesReportGETSerializer(serializers.ModelSerializer):
    user_name = serializers.CharField(source="user.name", read_only=True)
    state_name = serializers.CharField(source="state.name", read_only=True)
    district_name = serializers.CharField(source="district.name", read_only=True)
    invoice_no = serializers.CharField(source="invoice.invoice", read_only=True)
    class Meta:
        model = DailySalesReport
        fields = "__all__"


class BDMBDOReportSerializer(serializers.ModelSerializer):

    class Meta:
        model = BDMBDOReport
        fields = "__all__"


class BDMBDOReportGETSerializer(serializers.ModelSerializer):
    bdm_name = serializers.CharField(source="bdm.name", read_only=True)
    bdo_name = serializers.CharField(source="bdo.name", read_only=True)
    invoice_no = serializers.CharField(source="invoice.invoice", read_only=True)
    volume = serializers.CharField(source="invoice.total_amount", read_only=True)
    state_name = serializers.CharField(source="state.name", read_only=True)

    class Meta:
        model = BDMBDOReport
        fields = "__all__"


class SalesAnalysisProductSerializer(serializers.ModelSerializer):
    product_id = serializers.IntegerField(source='product.id', read_only=True)
    name = serializers.CharField(source='product.name', read_only=True)
    image = serializers.SerializerMethodField()

    class Meta:
        model = OrderItem
        fields = [
            'product_id',
            'name',
            'image',
            'quantity',
            'rate',
            'discount',
            'tax',
            'description',
        ]

    def get_image(self, obj):
        request = self.context.get("request")
        if obj.product and obj.product.image:
            if request:
                return request.build_absolute_uri(obj.product.image.url)
            return obj.product.image.url
        return None
    

class AddSalesAnalysisSerializer(serializers.ModelSerializer):

    class Meta:
        model = SalesAnalysis
        fields = "__all__"

class SalesAnalysisSerializer(serializers.ModelSerializer):
    customer = serializers.CharField(source='customer.name', read_only=True)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    family_id = serializers.IntegerField(source='created_by.family.id', read_only=True)
    family_name = serializers.CharField(source='created_by.family.name', read_only=True)
    state_name = serializers.CharField(source='state.name', read_only=True)
    district_name = serializers.CharField(source='district.name', read_only=True)
    invoice_number = serializers.CharField(source='invoice.invoice', read_only=True)
    invoice_amount = serializers.CharField(source='invoice.total_amount', read_only=True)
    product_details = serializers.SerializerMethodField()

    class Meta:
        model = SalesAnalysis
        fields = [
            'id', 'call_duration', 'customer',
            'customer_name', 'call_status', 'invoice',
            'invoice_number', 'status', 'note', 'state', 'phone',
            'state_name', 'district', 'district_name', 'product_details',
            'created_by', 'created_by_name','family_id', 'family_name',
            'invoice_amount', 'created_at', 'updated_at',
        ]
        read_only_fields = ['created_by', 'customer_name', 'created_at', 'updated_at']

    def get_product_details(self, obj):
        if not obj.invoice:
            return []

        items = obj.invoice.items.all()
        return SalesAnalysisProductSerializer(
            items,
            many=True,
            context=self.context
        ).data




class BDMOrderAnalysisStaffSerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(source='staff.name', read_only=True)

    class Meta:
        model = BDMOrderAnalysisStaff
        fields = [
            'id',
            'staff',
            'staff_name',
            'attendance_time',
            'status',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'staff_name', 'created_at', 'updated_at']



class BDMOrderAnalysisDataSerializer(serializers.ModelSerializer):
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    staff_entries = BDMOrderAnalysisStaffSerializer(many=True)
    present_count = serializers.SerializerMethodField()
    absent_count = serializers.SerializerMethodField()
    half_day_count = serializers.SerializerMethodField()

    class Meta:
        model = BDMOrderAnalysisData
        fields = [
            'id',
            'created_by',
            'created_by_name',
            'attendance_date',
            'present_count',
            'absent_count',
            'half_day_count',
            'staff_entries',
            'created_at',
            'updated_at',
        ]
        read_only_fields = [
            'id',
            'created_by',
            'created_by_name',
            'present_count',
            'absent_count',
            'half_day_count',
            'created_at',
            'updated_at',
        ]

    def get_present_count(self, obj):
        return obj.staff_entries.filter(status='present').count()

    def get_absent_count(self, obj):
        return obj.staff_entries.filter(status='absent').count()

    def get_half_day_count(self, obj):
        return obj.staff_entries.filter(status='half_day').count()

    def validate(self, attrs):
        attendance_date = attrs.get('attendance_date')
        created_by = self.context.get('created_by')
        staff_entries = self.initial_data.get('staff_entries', [])

        if not attendance_date:
            raise serializers.ValidationError({
                "attendance_date": "attendance_date is required."
            })

        if not staff_entries or not isinstance(staff_entries, list):
            raise serializers.ValidationError({
                "staff_entries": "At least one staff entry is required."
            })

        staff_ids = []
        for item in staff_entries:
            staff_id = item.get('staff')
            attendance_time = item.get('attendance_time')

            
            if not staff_id:
                raise serializers.ValidationError({
                    "staff_entries": "Each staff entry must contain staff."
                })

            if staff_id in staff_ids:
                raise serializers.ValidationError({
                    "staff_entries": f"Staff {staff_id} is added more than once in the same request."
                })

            staff_ids.append(staff_id)

        for staff_id in staff_ids:
            existing_qs = BDMOrderAnalysisStaff.objects.filter(
                staff_id=staff_id,
                analysis__created_by=created_by,
                analysis__attendance_date=attendance_date
            )

            if self.instance:
                existing_qs = existing_qs.exclude(analysis=self.instance)

            if existing_qs.exists():
                raise serializers.ValidationError({
                    "staff_entries": f"Staff id {staff_id} already has attendance for {attendance_date}."
                })

        return attrs

    @transaction.atomic
    def create(self, validated_data):
        staff_entries_data = validated_data.pop('staff_entries', [])
        created_by = self.context.get('created_by')

        analysis = BDMOrderAnalysisData.objects.create(
            created_by=created_by,
            **validated_data
        )

        for item in staff_entries_data:
            BDMOrderAnalysisStaff.objects.create(
                analysis=analysis,
                staff=item['staff'],
                attendance_time=item.get('attendance_time'),
                status=item['status']
            )

        return analysis

    @transaction.atomic
    def update(self, instance, validated_data):
        staff_entries_data = validated_data.pop('staff_entries', None)

        instance.attendance_date = validated_data.get(
            'attendance_date',
            instance.attendance_date
        )
        instance.save()

        if staff_entries_data is not None:
            instance.staff_entries.all().delete()

            for item in staff_entries_data:
                BDMOrderAnalysisStaff.objects.create(
                    analysis=instance,
                    staff=item['staff'],
                    attendance_time=item.get('attendance_time'),
                    status=item['status']
                )

        return instance



class BDMOrderAnalysisStaffFilterSerializer(serializers.ModelSerializer):
    staff_id = serializers.IntegerField(source='staff.id', read_only=True)
    staff_name = serializers.CharField(source='staff.name', read_only=True)
    family_id = serializers.IntegerField(source='staff.family.id', read_only=True)
    family_name = serializers.CharField(source='staff.family.name', read_only=True)
    attendance_date = serializers.DateField(source='analysis.attendance_date', read_only=True)

    class Meta:
        model = BDMOrderAnalysisStaff
        fields = [
            'staff_id',
            'staff_name',
            'family_id',
            'family_name',
            'status',
            'attendance_date',
        ]

class BdmOrderSelectionItemSerializer(serializers.ModelSerializer):
    order_id = serializers.IntegerField(source='order.id', read_only=True)
    order_invoice = serializers.CharField(source='order.invoice', read_only=True)

    class Meta:
        model = BdmOrderSelectionItem
        fields = [
            'id',
            'selection',
            'order',
            'order_id',
            'order_invoice',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'selection', 'created_at', 'updated_at']


class BdmOrderSelectionSerializer(serializers.ModelSerializer):
    items = BdmOrderSelectionItemSerializer(many=True, required=False)
    created_by_name = serializers.CharField(source='created_by.name', read_only=True)
    bdm_name = serializers.CharField(source='bdm.name', read_only=True)

    class Meta:
        model = BdmOrderSelection
        fields = [
            'id',
            'bdm',
            'bdm_name',
            'created_by',
            'created_by_name',
            'note',
            'items',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'created_by', 'created_at', 'updated_at']

    def create(self, validated_data):
        items_data = validated_data.pop('items', [])
        selection = BdmOrderSelection.objects.create(**validated_data)

        for item_data in items_data:
            BdmOrderSelectionItem.objects.create(selection=selection, **item_data)

        return selection

    def update(self, instance, validated_data):
        items_data = validated_data.pop('items', None)

        instance.bdm = validated_data.get('bdm', instance.bdm)
        instance.note = validated_data.get('note', instance.note)
        instance.save()

        if items_data is not None:
            instance.items.all().delete()
            for item_data in items_data:
                BdmOrderSelectionItem.objects.create(selection=instance, **item_data)

        return instance



class BdmDateWiseItemSerializer(serializers.Serializer):
    bdm_id = serializers.IntegerField()
    bdm_name = serializers.CharField()
    total_bill = serializers.IntegerField()
    total_order_count = serializers.IntegerField()
    total_volume = serializers.FloatField()
    total_call_duration = serializers.CharField()
    call_duration_average = serializers.FloatField()
    average_call_duration_minutes = serializers.FloatField()


class FamilyWiseBdmSerializer(serializers.Serializer):
    family_id = serializers.IntegerField(allow_null=True)
    family_name = serializers.CharField()
    bdm_count = serializers.IntegerField()
    total_bill = serializers.IntegerField()
    total_order_count = serializers.IntegerField()
    total_volume = serializers.FloatField()
    total_call_duration = serializers.CharField()
    call_duration_average = serializers.FloatField()
    average_call_duration_minutes = serializers.FloatField()
    bdm_data = BdmDateWiseItemSerializer(many=True)


class BdmDateWiseOverallSerializer(serializers.Serializer):
    created_date = serializers.DateField()
    bdo_present_count = serializers.IntegerField()
    bdo_absent_count = serializers.IntegerField()
    bdo_half_day_count = serializers.IntegerField()
    total_bill = serializers.IntegerField()
    total_volume = serializers.FloatField()
    total_call_duration = serializers.CharField()
    call_duration_average = serializers.FloatField()
    average_call_duration_minutes = serializers.FloatField()
    family_data = FamilyWiseBdmSerializer(many=True)

# End of  Reports and Analytics serializers section based on daily sales


# Seller related serializers

class CurrencySerializer(serializers.ModelSerializer):
    country_name = serializers.CharField(source="country.country_code", read_only=True)

    class Meta:
        model = Currency
        fields = [
            "id",
            "currency",
            "country",
            "country_name",
            "created_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["created_by", "created_at", "updated_at"]


class ProductSellerDetailsSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProductSellerDetails
        fields = "__all__"
        read_only_fields = ["created_by", "created_at", "updated_at"]


class ProductSellerDetailsViewSerializer(serializers.ModelSerializer):
    country_name = serializers.CharField(source="country.country_code", read_only=True)
    state_name = serializers.CharField(source="state.name", read_only=True)
    created_by_name = serializers.CharField(source="created_by.name", read_only=True)
    class Meta:
        model = ProductSellerDetails
        fields = [
            "id", "name", "company_name", "gstin",
            "reg_no", "phone", "alt_phone", "email",
            "address", "zipcode", "state", "country",
            "created_by", "country_name", "state_name",
            "created_by_name",
        ]


class ProductSellerInvoiceItemSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="product.name", read_only=True)

    class Meta:
        model = ProductSellerInvoiceItem
        fields = "__all__"


class ProductSellerInvoiceSerializer(serializers.ModelSerializer):
    items = ProductSellerInvoiceItemSerializer(many=True, read_only=True)
    seller_name = serializers.CharField(source="seller.name", read_only=True)
    currency_name = serializers.CharField(source="currency.currency", read_only=True)

    class Meta:
        model = ProductSellerInvoice
        fields = "__all__"

class ProductSellerInvoiceListSerializer(serializers.ModelSerializer):
    seller_name = serializers.CharField(source="seller.name", read_only=True)
    company_name = serializers.CharField(source="company.name", read_only=True)
    currency_name = serializers.CharField(source="currency.currency", read_only=True)

    class Meta:
        model = ProductSellerInvoice
        fields = [
            'id', 'invoice_no', 'seller_name', 'company_name', 'invoice_date', 
            'total_amount', 'currency', 'currency_name', 'currency_rate',
        ]


class EmplyeeExitAddSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmployeeExit
        fields = "__all__"

    def validate(self, attrs):
        employee = attrs.get("employee")

        if employee and EmployeeExit.objects.filter(employee=employee).exists():
            raise serializers.ValidationError({
                "employee": "Employee exit already exists for this employee. Duplicate entry is not allowed."
            })

        return attrs


class EmplyeeExitUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmployeeExit
        fields = "__all__"


class EmplyeeExitViewSerializer(serializers.ModelSerializer):
    employee_name = serializers.CharField(source="employee.name", read_only=True)
    employee_id = serializers.CharField(source="employee.staff_id", read_only=True)
    employee_department = serializers.CharField(source="employee.department_id.name", read_only=True)
    employee_designation = serializers.CharField(source="employee.designation", read_only=True)
    employee_date_of_joining = serializers.CharField(source="employee.join_date", read_only=True)
    handover_to_name = serializers.CharField(source="handover_to.name", read_only=True)
    logistics_clearance_by_name = serializers.CharField(source="logistics_clearance_by.name", read_only=True)
    finance_clearance_by_name = serializers.CharField(source="finance_clearance_by.name", read_only=True)
    hr_clearance_by_name = serializers.CharField(source="hr_clearance_by.name", read_only=True)
    sales_clearance_by_name = serializers.CharField(source="sales_clearance_by.name", read_only=True)
    it_clearance_by_name = serializers.CharField(source="it_clearance_by.name", read_only=True)
    created_by_name = serializers.CharField(source="created_by.name", read_only=True)
    class Meta:
        model = EmployeeExit
        fields = [
            'id', 'employee', 'employee_name', 'employee_id', 'employee_department',
            'employee_designation', 'employee_date_of_joining', 'exit_date', 'feedback',
            'reason_type', 'exit_reason_note', 'asset_responsibility', 'handover_to',
            'handover_to_name', 'handover_date', 'logistics_clearance', 'logistics_clearance_date',
            'logistics_clearance_by', 'logistics_clearance_by_name', 'logistics_clearance_note',
            'logistics_clearence_signature', 'finance_clearance', 'finance_clearance_date',
            'finance_clearance_by', 'finance_clearance_by_name', 'finance_clearance_note',
            'finance_clearance_signature', 'hr_clearance', 'hr_clearance_date', 'hr_clearance_by',
            'hr_clearance_by_name', 'hr_clearance_note', 'hr_clearance_signature', 'sales_clearance',
            'sales_clearance_date', 'sales_clearance_by', 'sales_clearance_by_name', 'sales_clearance_note',
            'sales_clearance_signature', 'it_clearance', 'it_clearance_date', 'it_clearance_by',
            'it_clearance_by_name', 'it_clearance_note', 'it_clearance_signature', 'employee_signature',
            'exit_form_date', 'created_by', 'created_by_name', 'created_at', 'updated_at',

        ]


class ProductStockExcelExportSerializer(serializers.ModelSerializer):
    product_name = serializers.CharField(source="name", read_only=True)
    units = serializers.CharField(source="unit", read_only=True)

    class Meta:
        model = Products
        fields = [
            "product_name",
            "units",
            "stock",
        ]





class OrderItemExcelExportSerializer(serializers.ModelSerializer):
    date = serializers.CharField(source="order.order_date", read_only=True)
    voucher_no = serializers.CharField(source="order.invoice", read_only=True)
    state = serializers.CharField(source="order.state.name", read_only=True)
    company_id = serializers.IntegerField(source="order.company.id", read_only=True)
    company_name = serializers.CharField(source="order.company.name", read_only=True)
    party_name = serializers.SerializerMethodField()
    item_name = serializers.SerializerMethodField()
    item_quantity = serializers.SerializerMethodField()
    item_rate = serializers.SerializerMethodField()
    unit = serializers.SerializerMethodField()
    item_basic_amount = serializers.SerializerMethodField()
    tax_percentage = serializers.SerializerMethodField()
    tax = serializers.SerializerMethodField()
    total_amount = serializers.SerializerMethodField()

    class Meta:
        model = OrderItem
        fields = [
            "date",
            "state",
            "company_id",
            "company_name",
            "voucher_no",
            "party_name",
            "item_name",
            "item_quantity",
            "item_rate",
            "unit",
            "item_basic_amount",
            "tax_percentage",
            "tax",
            "total_amount",
        ]

    def _to_decimal(self, value):
        if value is None:
            return Decimal("0")
        return Decimal(str(value))

    def _round_2(self, value):
        return round(float(value), 2)

    def _net_rate(self, obj):
        rate = self._to_decimal(obj.rate)
        discount = self._to_decimal(obj.discount)

        net_rate = rate - discount

        if net_rate < Decimal("0"):
            net_rate = Decimal("0")

        return net_rate

    def _gross_amount(self, obj):
        quantity = self._to_decimal(obj.quantity)
        return self._net_rate(obj) * quantity

    def _basic_amount(self, obj):
        gross_amount = self._gross_amount(obj)
        tax_percentage = self._to_decimal(obj.tax)

        if tax_percentage <= Decimal("0"):
            return gross_amount

        basic_amount = gross_amount / (
            Decimal("1") + (tax_percentage / Decimal("100"))
        )

        return basic_amount

    def _tax_amount(self, obj):
        gross_amount = self._gross_amount(obj)
        basic_amount = self._basic_amount(obj)

        return gross_amount - basic_amount

    def get_party_name(self, obj):
        billing_address = getattr(obj.order, "billing_address", None)

        if billing_address and billing_address.name:
            return billing_address.name

        return ""

    def get_item_name(self, obj):
        if hasattr(obj, "variant") and obj.variant and obj.variant.name:
            return obj.variant.name

        if obj.product and obj.product.name:
            return obj.product.name

        return ""

    def get_item_quantity(self, obj):
        return obj.quantity or 0

    def get_item_rate(self, obj):
        return self._round_2(self._net_rate(obj))

    def get_unit(self, obj):
        if obj.product and obj.product.unit:
            return obj.product.unit

        return ""

    def get_item_basic_amount(self, obj):
        return self._round_2(self._basic_amount(obj))

    def get_tax(self, obj):
        return self._round_2(self._tax_amount(obj))

    def get_total_amount(self, obj):
        return self._round_2(self._gross_amount(obj))
    
    def get_tax_percentage(self, obj):
        if obj.tax is not None:
            return self._round_2(obj.tax)

        if obj.product and obj.product.tax is not None:
            return self._round_2(obj.product.tax)

        return 0




class ShippingAddressExcelExportSerializer(serializers.ModelSerializer):
    bill_name = serializers.CharField(source="name", read_only=True)
    state = serializers.SerializerMethodField()
    pin_code = serializers.CharField(source="zipcode", read_only=True)

    class Meta:
        model = Shipping
        fields = [
            "name",
            "bill_name",
            "address",
            "state",
            "country",
            "pin_code",
        ]

    def get_state(self, obj):
        if obj.state:
            return obj.state.name
        return ""
    


class EmployeeLeavePostPutSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmployeeLeave
        fields = [
            "id",
            "leave_type",
            "no_of_days",
            "start_date",
            "end_date",
            "reason",
            "approval_status",
            "manager_note",
            "manager",
        ]
        read_only_fields = ["id"]


class EmployeeLeaveGetSerializer(serializers.ModelSerializer):
    employee_name = serializers.CharField(source="employee.name", read_only=True)
    employee_id = serializers.CharField(source="employee.employee_id", read_only=True)
    manager_name = serializers.CharField(source="manager.name", read_only=True)

    class Meta:
        model = EmployeeLeave
        fields = [
            "id",
            "employee",
            "employee_name",
            "employee_id",
            "leave_type",
            "no_of_days",
            "start_date",
            "end_date",
            "reason",
            "approval_status",
            "manager",
            "manager_name",
            "manager_note",
            "created_at",
            "updated_at",
        ]



# staff attendance related serializers for BDM order analysis


class StaffAttendanceTeamWriteSerializer(serializers.ModelSerializer):
    class Meta:
        model = StaffAttendanceTeam
        fields = [
            "id",
            "team_name",
            "team_leader",
        ]


class StaffAttendanceTeamReadSerializer(serializers.ModelSerializer):
    team_leader_name = serializers.CharField(source="team_leader.name", read_only=True)

    class Meta:
        model = StaffAttendanceTeam
        fields = [
            "id",
            "team_name",
            "team_leader",
            "team_leader_name",
            "created_at",
            "updated_at",
        ]



class StaffAttendanceTeamMembersWriteSerializer(serializers.ModelSerializer):
    class Meta:
        model = StaffAttendanceTeamMembers
        fields = [
            "id",
            "team",
            "member",
        ]


class StaffAttendanceTeamMembersReadSerializer(serializers.ModelSerializer):
    team_name = serializers.CharField(source="team.team_name", read_only=True)
    member_name = serializers.CharField(source="member.name", read_only=True)

    class Meta:
        model = StaffAttendanceTeamMembers
        fields = [
            "id",
            "team",
            "team_name",
            "member",
            "member_name",
            "created_at",
            "updated_at",
        ]


class StaffAttendanceWriteSerializer(serializers.ModelSerializer):
    class Meta:
        model = StaffAttendance
        fields = [
            "id",
            "staff",
            "attendance_date",
            "attendance_time",
            "status",
            "approval_status",
            "approved_by",
            "approved_at",
            "manager_note",
        ]
        read_only_fields = ["approved_by", "approved_at"]


class StaffAttendanceReadSerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(source="staff.name", read_only=True)
    submitted_by_name = serializers.CharField(source="submitted_by.name", read_only=True)
    approved_by_name = serializers.CharField(source="approved_by.name", read_only=True)

    class Meta:
        model = StaffAttendance
        fields = [
            "id",
            "staff",
            "staff_name",
            "attendance_date",
            "attendance_time",
            "status",
            "approval_status",
            "submitted_by",
            "submitted_by_name",
            "approved_by",
            "approved_by_name",
            "approved_at",
            "manager_note",
            "created_at",
            "updated_at",
        ]


class StaffAttendanceApprovalSerializer(serializers.Serializer):
    approval_status = serializers.ChoiceField(
        choices=["approved", "rejected"]
    )
    manager_note = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True
    )

class StaffAttendanceTeamMemberSerializer(serializers.ModelSerializer):
    member_name = serializers.CharField(source="member.name", read_only=True)
    team_name = serializers.CharField(source="team.team_name", read_only=True)

    class Meta:
        model = StaffAttendanceTeamMembers
        fields = [
            "id",
            "team",
            "team_name",
            "member",
            "member_name",
            "created_at",
            "updated_at",
        ]




# internal mail for users

class InternalMailRecipientVisibilityMixin:
    """
    Controls recipient visibility based on the authenticated user.

    Sender:
        Can see To, CC and all BCC recipients.

    To / CC recipient:
        Can see To and CC recipients.
        Cannot see any BCC recipient.

    BCC recipient:
        Can see To and CC recipients.
        Can see only themselves in BCC.
    """

    def get_auth_user(self):
        return self.context.get("auth_user")

    def get_current_user_recipient_type(self, obj):
        auth_user = self.get_auth_user()

        if not auth_user:
            return None

        if obj.sender_id == auth_user.id:
            return "sender"

        if obj.recipients.filter(pk=auth_user.pk).exists():
            return "to"

        if obj.cc_recipients.filter(pk=auth_user.pk).exists():
            return "cc"

        if obj.bcc_recipients.filter(pk=auth_user.pk).exists():
            return "bcc"

        return None

    def get_visible_bcc_users(self, obj):
        auth_user = self.get_auth_user()

        if not auth_user:
            return []

        # Sender sees the complete BCC list.
        if obj.sender_id == auth_user.id:
            return obj.bcc_recipients.all()

        # A BCC recipient sees only themselves.
        if obj.bcc_recipients.filter(pk=auth_user.pk).exists():
            return [auth_user]

        # To and CC users must not see BCC users.
        return []

    def get_bcc_recipients(self, obj):
        """
        Return only visible BCC user IDs.

        This prevents leaking all BCC IDs through the raw
        ManyToMany serializer field.
        """
        return [
            user.id
            for user in self.get_visible_bcc_users(obj)
        ]

    def get_bcc_recipients_data(self, obj):
        return InternalMailUserSerializer(
            self.get_visible_bcc_users(obj),
            many=True,
            context=self.context,
        ).data
    

class InternalMailUserSerializer(serializers.ModelSerializer):
    department = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            "id",
            "name",
            "email",
            "department",
        ]

    def get_department(self, obj):
        return (
            obj.department_id.name
            if obj.department_id
            else None
        )

class InternalMailAttachmentSerializer(serializers.ModelSerializer):
    document_url = serializers.SerializerMethodField()

    class Meta:
        model = InternalMailAttachment
        fields = ["id", "document", "document_url", "uploaded_at"]

    def get_document_url(self, obj):
        request = self.context.get("request")
        if obj.document and request:
            return request.build_absolute_uri(obj.document.url)
        if obj.document:
            return obj.document.url
        return None


class InternalMailSerializer(
    InternalMailRecipientVisibilityMixin,
    serializers.ModelSerializer,
):
    sender_name = serializers.CharField(
        source="sender.name",
        read_only=True,
    )

    sender_data = InternalMailUserSerializer(
        source="sender",
        read_only=True,
    )

    recipients_data = InternalMailUserSerializer(
        source="recipients",
        many=True,
        read_only=True,
    )

    cc_recipients_data = InternalMailUserSerializer(
        source="cc_recipients",
        many=True,
        read_only=True,
    )

    # Never expose the raw ManyToMany BCC relation.
    bcc_recipients = serializers.SerializerMethodField()
    bcc_recipients_data = serializers.SerializerMethodField()

    current_user_recipient_type = serializers.SerializerMethodField()

    attachments = InternalMailAttachmentSerializer(
        many=True,
        read_only=True,
    )

    is_reply = serializers.SerializerMethodField()
    parent_mail_subject = serializers.SerializerMethodField()
    parent_mail_sender_name = serializers.SerializerMethodField()
    reply_count = serializers.SerializerMethodField()

    is_read = serializers.SerializerMethodField()
    read_at = serializers.SerializerMethodField()

    class Meta:
        model = InternalMail

        fields = [
            "id",

            # From
            "sender",
            "sender_name",
            "sender_data",

            # To
            "recipients",
            "recipients_data",

            # CC
            "cc_recipients",
            "cc_recipients_data",

            # BCC: visibility-controlled fields
            "bcc_recipients",
            "bcc_recipients_data",

            "current_user_recipient_type",

            "parent_mail",
            "parent_mail_subject",
            "parent_mail_sender_name",
            "is_reply",
            "reply_count",

            "subject",
            "message",
            "attachments",

            "send_external_email",
            "external_email_status",
            "external_sender_email",
            "external_sent_at",
            "external_email_error",
            "external_recipient_count",

            "is_read",
            "read_at",

            "is_deleted_by_sender",
            "created_at",
        ]

        read_only_fields = [
            "sender",
            "sender_data",
            "recipients",
            "cc_recipients",
            "parent_mail",
            "is_deleted_by_sender",
            "created_at",
            "is_read",
            "read_at",

            "send_external_email",
            "external_email_status",
            "external_sender_email",
            "external_sent_at",
            "external_email_error",
            "external_recipient_count",
        ]

    def get_is_reply(self, obj):
        return obj.parent_mail_id is not None

    def get_parent_mail_subject(self, obj):
        return (
            obj.parent_mail.subject
            if obj.parent_mail
            else None
        )

    def get_parent_mail_sender_name(self, obj):
        return (
            obj.parent_mail.sender.name
            if obj.parent_mail
            else None
        )

    def get_reply_count(self, obj):
        return obj.replies.count()

    def _get_user_read_status(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return None

        if obj.sender_id == auth_user.id:
            return None

        prefetched_statuses = getattr(
            obj,
            "current_user_read_statuses",
            None,
        )

        if prefetched_statuses is not None:
            return (
                prefetched_statuses[0]
                if prefetched_statuses
                else None
            )

        return obj.read_statuses.filter(
            user=auth_user,
        ).first()

    def get_is_read(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return False

        if obj.sender_id == auth_user.id:
            return True

        read_status = self._get_user_read_status(obj)

        return (
            read_status.is_read
            if read_status
            else False
        )

    def get_read_at(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return None

        if obj.sender_id == auth_user.id:
            return None

        read_status = self._get_user_read_status(obj)

        return (
            read_status.read_at
            if read_status
            else None
        )



class InternalMailThreadSerializer(
    InternalMailRecipientVisibilityMixin,
    serializers.ModelSerializer,
):
    sender_name = serializers.CharField(
        source="sender.name",
        read_only=True,
    )

    sender_data = InternalMailUserSerializer(
        source="sender",
        read_only=True,
    )

    recipients_data = InternalMailUserSerializer(
        source="recipients",
        many=True,
        read_only=True,
    )

    cc_recipients_data = InternalMailUserSerializer(
        source="cc_recipients",
        many=True,
        read_only=True,
    )

    bcc_recipients = serializers.SerializerMethodField()
    bcc_recipients_data = serializers.SerializerMethodField()

    current_user_recipient_type = serializers.SerializerMethodField()

    attachments = InternalMailAttachmentSerializer(
        many=True,
        read_only=True,
    )

    is_read = serializers.SerializerMethodField()
    read_at = serializers.SerializerMethodField()

    class Meta:
        model = InternalMail

        fields = [
            "id",

            # From
            "sender",
            "sender_name",
            "sender_data",

            # To
            "recipients",
            "recipients_data",

            # CC
            "cc_recipients",
            "cc_recipients_data",

            # BCC: visibility controlled
            "bcc_recipients",
            "bcc_recipients_data",

            "current_user_recipient_type",

            "parent_mail",
            "subject",
            "message",
            "attachments",

            "is_read",
            "read_at",
            "created_at",

            "send_external_email",
            "external_email_status",
            "external_sender_email",
            "external_sent_at",
            "external_email_error",
            "external_recipient_count",
        ]

        read_only_fields = [
            "sender",
            "recipients",
            "cc_recipients",
            "parent_mail",
            "is_read",
            "read_at",
            "created_at",
        ]

    def _get_user_read_status(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return None

        prefetched_statuses = getattr(
            obj,
            "current_user_read_statuses",
            None,
        )

        if prefetched_statuses is not None:
            return (
                prefetched_statuses[0]
                if prefetched_statuses
                else None
            )

        return obj.read_statuses.filter(
            user=auth_user,
        ).first()

    def get_is_read(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return False

        if obj.sender_id == auth_user.id:
            return True

        read_status = self._get_user_read_status(obj)

        return (
            read_status.is_read
            if read_status
            else False
        )

    def get_read_at(self, obj):
        auth_user = self.context.get("auth_user")

        if not auth_user:
            return None

        if obj.sender_id == auth_user.id:
            return None

        read_status = self._get_user_read_status(obj)

        return (
            read_status.read_at
            if read_status
            else None
        )

    

    # --------------------------
    # LOCAL PURCHASE---------------
    # ----------------------


class LocalPurchaseOrderItemSerializer(serializers.ModelSerializer):

    class Meta:
        model = LocalPurchaseOrderItem
        fields = [
            "id",
            "product",
            "product_description",
            "unit",
            "quantity",
            "rate",
            "amount"
        ]



class LocalPurchaseOrderSerializer(serializers.ModelSerializer):
    items = LocalPurchaseOrderItemSerializer(
        many=True,
        required=False
    )

    requested_by_name = serializers.CharField(
        source="requested_by.name",
        read_only=True,
        allow_null=True
    )

    approved_by_name = serializers.CharField(
        source="approved_by.name",
        read_only=True,
        allow_null=True
    )

    confirmed_by_name = serializers.CharField(
        source="confirmed_by.name",
        read_only=True,
        allow_null=True
    )

    company_name = serializers.CharField(
        source="company.name",
        read_only=True,
        allow_null=True
    )

    bank_name = serializers.CharField(
        source="bank.name",
        read_only=True,
        allow_null=True
    )

    class Meta:
        model = LocalPurchaseOrder

        fields = [
            "id",
            "invoice",
            "date",
            "status",

            "company",
            "company_name",

            "requested_by",
            "requested_by_name",

            "approved_by",
            "approved_by_name",

            "confirmed_by",
            "confirmed_by_name",

            "bank",
            "bank_name",

            "note",
            "items",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "invoice",
            "requested_by",
            "approved_by",
            "confirmed_by",
            "created_at",
            "updated_at",
        ]

    def create(self, validated_data):
        items_data = validated_data.pop(
            "items",
            []
        )

        lpo = LocalPurchaseOrder.objects.create(
            **validated_data
        )

        for item_data in items_data:
            LocalPurchaseOrderItem.objects.create(
                lpo=lpo,
                **item_data
            )

        return lpo

    def update(self, instance, validated_data):
        items_data = validated_data.pop(
            "items",
            None
        )

        instance.date = validated_data.get(
            "date",
            instance.date
        )

        instance.company = validated_data.get(
            "company",
            instance.company
        )

        instance.bank = validated_data.get(
            "bank",
            instance.bank
        )

        instance.note = validated_data.get(
            "note",
            instance.note
        )

        instance.save()

        if items_data is not None:
            instance.items.all().delete()

            for item_data in items_data:
                LocalPurchaseOrderItem.objects.create(
                    lpo=instance,
                    **item_data
                )

        return instance




class CommissionReceiptSerializer(serializers.ModelSerializer):
    created_by_name = serializers.ReadOnlyField(source='created_by.name')
    bank_name = serializers.ReadOnlyField(source='bank.name')
    order_name = serializers.ReadOnlyField(source='order.invoice')

    class Meta:
        model = CommissionReceipt

        fields = [
            'id',
            'order',
            'order_name',
            'payment_receipt',
            'amount',
            'bank',
            'bank_name',
            'transactionID',
            'received_at',
            'created_by',
            'created_by_name',
            'remark',
            'created_at',
            'updated_at',
        ]

        read_only_fields = [
            'id',
            'payment_receipt',
            'created_by',
            'created_by_name',
            'order_name',
        ]

    def validate_amount(self, value):
        try:
            amount = float(value)
        except (TypeError, ValueError):
            raise serializers.ValidationError(
                "Amount must be a valid number."
            )

        if amount <= 0:
            raise serializers.ValidationError(
                "Amount must be greater than zero."
            )

        return value



# PERFORMA INVOICE UPDATE SERIALIZERS

class PerfomaInvoiceOrderItemUpdateSerializer(serializers.ModelSerializer):

    class Meta:
        model = PerfomaInvoiceOrderItem
        fields = [
            "product",
            "description",
            "rate",
            "tax",
            "discount",
            "quantity",
        ]

    def validate_quantity(self, value):
        if value <= 0:
            raise serializers.ValidationError(
                "Quantity must be greater than 0."
            )
        return value

    def validate_rate(self, value):
        if value < 0:
            raise serializers.ValidationError(
                "Rate cannot be negative."
            )
        return value

    def validate_discount(self, value):
        if value is not None and value < 0:
            raise serializers.ValidationError(
                "Discount cannot be negative."
            )
        return value


class PerfomaInvoiceOrderUpdateSerializer(serializers.ModelSerializer):

    warehouse_id = serializers.PrimaryKeyRelatedField(
        source="warehouses_obj",
        queryset=WareHouse.objects.all(),
        required=False,
        allow_null=True
    )

    class Meta:
        model = PerfomaInvoiceOrder

        fields = [
            "manage_staff",
            "warehouse_id",
            "company",
            "customer",
            "billing_address",
            "order_date",
            "family",
            "state",
            "code_charge",
            "shipping_mode",
            "shipping_charge",
            "status",
            "total_amount",
            "note",
            "parcel_note",
        ]


class PerfomaInvoiceOrderItemAddSerializer(serializers.ModelSerializer):

    class Meta:
        model = PerfomaInvoiceOrderItem
        fields = [
            "product",
            "description",
            "rate",
            "tax",
            "discount",
            "quantity",
        ]

    def validate_quantity(self, value):
        if value <= 0:
            raise serializers.ValidationError(
                "Quantity must be greater than 0."
            )
        return value

    def validate_rate(self, value):
        if value < 0:
            raise serializers.ValidationError(
                "Rate cannot be negative."
            )
        return value

    def validate_discount(self, value):
        if value is not None and value < 0:
            raise serializers.ValidationError(
                "Discount cannot be negative."
            )
        return value



# point system

class ProductPointSystemSerializer(serializers.ModelSerializer):

    product_name = serializers.CharField(
        source="product.name",
        read_only=True,
        allow_null=True
    )

    created_by_name = serializers.CharField(
        source="created_by.name",
        read_only=True,
        allow_null=True
    )

    point_type_name = serializers.CharField(
        source="get_point_type_display",
        read_only=True
    )

    class Meta:
        model = ProductPointSystem

        fields = [
            "id",
            "point_type",
            "point_type_name",
            "product",
            "product_name",
            "quantity",
            "point",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "created_by",
            "created_by_name",
            "point_type_name",
            "created_at",
            "updated_at",
        ]

    def validate(self, data):

        # For PUT/PATCH, use existing values if not provided
        point_type = data.get(
            "point_type",
            getattr(self.instance, "point_type", None)
        )

        product = data.get(
            "product",
            getattr(self.instance, "product", None)
        )

        quantity = data.get(
            "quantity",
            getattr(self.instance, "quantity", None)
        )

        point = data.get(
            "point",
            getattr(self.instance, "point", None)
        )

        # POINT VALIDATION
        if point is not None and point < 0:
            raise serializers.ValidationError({
                "point": "Point cannot be negative."
            })

        # PRODUCT TYPE
        if point_type == "product":

            if not product:
                raise serializers.ValidationError({
                    "product": "Product is required when point type is product."
                })

            if quantity is None:
                raise serializers.ValidationError({
                    "quantity": "Quantity is required when point type is product."
                })

            if quantity <= 0:
                raise serializers.ValidationError({
                    "quantity": "Quantity must be greater than 0."
                })

            # CHECK DUPLICATE PRODUCT
            duplicate = ProductPointSystem.objects.filter(
                point_type="product",
                product=product
            )

            # Exclude current record during update
            if self.instance:
                duplicate = duplicate.exclude(
                    pk=self.instance.pk
                )

            if duplicate.exists():
                raise serializers.ValidationError({
                    "product": (
                        f"Point system already exists for "
                        f"product '{product.name}'. "
                        f"Duplicate products are not allowed."
                    )
                })

        else:

            # CHECK DUPLICATE POINT TYPE
            duplicate = ProductPointSystem.objects.filter(
                point_type=point_type
            )

            # Exclude current record during update
            if self.instance:
                duplicate = duplicate.exclude(
                    pk=self.instance.pk
                )

            if duplicate.exists():
                point_type_name = dict(
                    ProductPointSystem.POINT_TYPE_CHOICES
                ).get(point_type, point_type)

                raise serializers.ValidationError({
                    "point_type": (
                        f"Point system for '{point_type_name}' "
                        f"already exists. Duplicate point types "
                        f"are not allowed."
                    )
                })

            # Other point types don't require product/quantity
            data["product"] = None
            data["quantity"] = None

        return data



class OrderStatusHistorySerializer(serializers.ModelSerializer):

    order_id = serializers.IntegerField(
        source="order.id",
        read_only=True
    )

    invoice = serializers.CharField(
        source="order.invoice",
        read_only=True
    )

    changed_user_id = serializers.IntegerField(
        source="changed_by.id",
        read_only=True,
        allow_null=True
    )

    changed_user_name = serializers.CharField(
        source="changed_by.name",
        read_only=True,
        allow_null=True
    )

    changed_user_eid = serializers.CharField(
        source="changed_by.eid",
        read_only=True,
        allow_null=True
    )

    class Meta:
        model = OrderStatusHistory
        fields = [
            "id",
            "order",
            "order_id",
            "invoice",
            "previous_status",
            "current_status",
            "changed_by",
            "changed_user_id",
            "changed_user_name",
            "changed_user_eid",
            "changed_at",
        ]


# vehicle and vehicle km entry serializers

class VehicleSerializer(serializers.ModelSerializer):
    createed_by_name = serializers.CharField(
        source="createed_by.name",
        read_only=True
    )

    class Meta:
        model = Vehicle

        fields = [
            "id",
            "name",
            "registration_number",
            "model",
            "image",
            "createed_by",
            "createed_by_name",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "createed_by",
            "createed_by_name",
            "created_at",
            "updated_at",
        ]


class VehicleKMEntrySerializer(serializers.ModelSerializer):
    vehicle_name = serializers.CharField(source="vehicle.name", read_only=True)
    registration_number = serializers.CharField(source="vehicle.registration_number", read_only=True)
    created_by_name = serializers.CharField(source="created_by.name", read_only=True)
    
    class Meta:
        model = VehicleKMEntry
    
        fields = [
            "id",
            "date",
            "vehicle",
            "vehicle_name",
            "registration_number",
            "starting_km",
            "end_km",
            "used_km",
            "petrol",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
            ]
    
        read_only_fields = [
            "id",
            "vehicle_name",
            "registration_number",
            "used_km",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
            ]
    
        def validate(self, attrs):
            starting_km = attrs.get(
                "starting_km",
                getattr(self.instance, "starting_km", None)
            )
    
            end_km = attrs.get(
                "end_km",
                getattr(self.instance, "end_km", None)
            )
    
            if (
                starting_km is not None
                and end_km is not None
                and end_km < starting_km
            ):
                raise serializers.ValidationError({
                    "end_km": "End KM cannot be less than Starting KM."
                })
    
            return attrs



class VehicleServiceHistorySerializer(serializers.ModelSerializer):

    vehicle_name = serializers.CharField(
        source="vehicle.name",
        read_only=True
    )

    registration_number = serializers.CharField(
        source="vehicle.registration_number",
        read_only=True
    )

    vehicle_model = serializers.CharField(
        source="vehicle.model",
        read_only=True
    )

    created_by_name = serializers.CharField(
        source="created_by.name",
        read_only=True
    )

    class Meta:
        model = VehicleServiceHistory

        fields = [
            "id",
            "vehicle",
            "vehicle_name",
            "registration_number",
            "vehicle_model",
            "service_date",
            "service_type",
            "service_center",
            "odometer_km",
            "service_cost",
            "description",
            "next_service_date",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "created_by",
            "created_at",
            "updated_at",
        ]



# salary data serializers

class StaffSalaryIncrementSerializer(serializers.ModelSerializer):
    created_by_name = serializers.CharField(
        source="created_by.name",
        read_only=True
    )

    class Meta:
        model = StaffSalaryIncrement

        fields = [
            "id",
            "year",
            "previous_salary",
            "increment_amount",
            "new_salary",
            "remarks",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "previous_salary",
            "new_salary",
            "created_by",
            "created_at",
            "updated_at",
        ]


class StaffSalarySerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(
        source="staff.name",
        read_only=True
    )

    staff_eid = serializers.CharField(
        source="staff.eid",
        read_only=True
    )

    staff_id_number = serializers.CharField(
        source="staff.staff_id",
        read_only=True
    )

    designation = serializers.CharField(
        source="staff.designation",
        read_only=True
    )

    department_name = serializers.CharField(
        source="staff.department_id.name",
        read_only=True
    )

    created_by_name = serializers.CharField(
        source="created_by.name",
        read_only=True
    )

    increments = StaffSalaryIncrementSerializer(
        many=True,
        read_only=True
    )

    class Meta:
        model = StaffSalary

        fields = [
            "id",
            "staff",
            "staff_name",
            "staff_eid",
            "staff_id_number",
            "designation",
            "department_name",
            "salary",
            "created_by",
            "created_by_name",
            "created_at",
            "updated_at",
            "increments",
        ]

        read_only_fields = [
            "created_by",
            "created_at",
            "updated_at",
        ]



class StaffMonthlySalarySerializer(serializers.ModelSerializer):
    staff_name = serializers.CharField(
        source="staff.name",
        read_only=True
    )

    staff_id = serializers.CharField(
        source="staff.staff_id",
        read_only=True
    )

    class Meta:
        model = StaffMonthlySalary
        fields = [
            "id",
            "staff",
            "staff_name",
            "staff_id",
            "month",
            "year",
            "present",
            "absent",
            "half_day",
            "paid_leaves",
            "bonus",
            "incentives",
            "late_comes",
            "fines",
            "note",
        ]

    def validate_month(self, value):
        if value < 1 or value > 12:
            raise serializers.ValidationError(
                "Month must be between 1 and 12."
            )

        return value

    def validate(self, data):
        staff = data.get("staff")
        month = data.get("month")
        year = data.get("year")

        queryset = StaffMonthlySalary.objects.filter(
            staff=staff,
            month=month,
            year=year
        )

        if self.instance:
            queryset = queryset.exclude(
                pk=self.instance.pk
            )

        if queryset.exists():
            raise serializers.ValidationError({
                "message":
                    "Monthly salary data already exists "
                    "for this staff, month and year."
            })

        return data
    

# InternationalPurchase

class InternationalPurchaseOrderItemSerializer(serializers.ModelSerializer):

    class Meta:
        model = InternationalPurchaseOrderItem
        fields = [
            "id",
            "product_name",
            "color",
            "size",
            "total_pcs",
            "unit_price",
            "total_price",
            "image",
            "note",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "total_price",
            "created_at",
            "updated_at",
        ]


class InternationalPurchaseSerializer(serializers.ModelSerializer):

    items = InternationalPurchaseOrderItemSerializer(many=True)

    buyer_name = serializers.CharField(
        source="buyer.name",
        read_only=True,
        default=None
    )

    supplier_country_name = serializers.CharField(
        source="supplierCountry.country_name",
        read_only=True,
        default=None
    )

    prepared_by_name = serializers.CharField(
        source="prepared_by.name",
        read_only=True,
        default=None
    )

    ordered_by_name = serializers.CharField(
        source="ordered_by.name",
        read_only=True,
        default=None
    )

    approved_by_1_name = serializers.CharField(
        source="approved_by_1.name",
        read_only=True,
        default=None
    )

    approved_by_2_name = serializers.CharField(
        source="approved_by_2.name",
        read_only=True,
        default=None
    )

    approved_by_3_name = serializers.CharField(
        source="approved_by_3.name",
        read_only=True,
        default=None
    )

    total_quantity = serializers.SerializerMethodField()
    grand_total = serializers.SerializerMethodField()

    approval_count = serializers.SerializerMethodField()
    approval_progress = serializers.SerializerMethodField()
    can_confirm = serializers.SerializerMethodField()
    can_approve = serializers.SerializerMethodField()
    is_approved_by_me = serializers.SerializerMethodField()
    can_reject = serializers.SerializerMethodField()

    class Meta:
        model = InternationalPurchase

        fields = [
            "id",
            "buyer",
            "buyer_name",
            "date",
            "invoice",
            "supplierCompany",
            "supplierName",
            "supplierEmail",
            "supplierPhone",
            "supplierAddress",
            "supplierCountry",
            "supplier_country_name",
            "status",
            "description",

            "prepared_by",
            "prepared_by_name",
            "prepared_at",
            "prepared_signature",

            "ordered_by",
            "ordered_by_name",
            "ordered_at",
            "ordered_signature",

            "approved_by_1",
            "approved_by_1_name",
            "approved_at_1",
            "approved_signature_1",

            "approved_by_2",
            "approved_by_2_name",
            "approved_at_2",
            "approved_signature_2",

            "approved_by_3",
            "approved_by_3_name",
            "approved_at_3",
            "approved_signature_3",

            "approval_count",
            "approval_progress",
            "can_confirm",
            "can_approve",
            "can_reject",
            "is_approved_by_me",

            "items",
            "total_quantity",
            "grand_total",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "id",
            "invoice",
            "status",
            "prepared_by",
            "prepared_at",
            "prepared_signature",
            "ordered_by",
            "ordered_at",
            "ordered_signature",
            "approved_by_1",
            "approved_at_1",
            "approved_signature_1",
            "approved_by_2",
            "approved_at_2",
            "approved_signature_2",
            "approved_by_3",
            "approved_at_3",
            "approved_signature_3",
            "created_at",
            "updated_at",
        ]

    def get_total_quantity(self, obj):
        return sum(
            item.total_pcs or 0
            for item in obj.items.all()
        )

    def get_grand_total(self, obj):
        total = sum(
            (
                item.total_price or Decimal("0.00")
                for item in obj.items.all()
            ),
            Decimal("0.00")
        )

        return str(total.quantize(Decimal("0.01")))

    def validate_items(self, value):

        if not value:
            raise serializers.ValidationError(
                "At least one purchase order item is required."
            )

        for index, item in enumerate(value, start=1):

            quantity = item.get("total_pcs")
            unit_price = item.get("unit_price")

            if quantity is None or quantity <= 0:
                raise serializers.ValidationError(
                    f"Item {index}: Quantity must be greater than zero."
                )

            if unit_price is None or unit_price < 0:
                raise serializers.ValidationError(
                    f"Item {index}: Enter a valid unit price."
                )

            total_price = quantity * unit_price

            if total_price > Decimal("9999999999.99"):
                raise serializers.ValidationError(
                    f"Item {index}: Total price exceeds the allowed limit."
                )

        return value

    @transaction.atomic
    def create(self, validated_data):

        items_data = validated_data.pop("items")

        purchase = InternationalPurchase.objects.create(
            **validated_data
        )

        for item_data in items_data:

            quantity = item_data.get("total_pcs", 0)
            unit_price = item_data.get(
                "unit_price", Decimal("0.00")
            )

            item_data["total_price"] = quantity * unit_price

            InternationalPurchaseOrderItem.objects.create(
                international_purchase=purchase,
                **item_data
            )

        return purchase

    def get_approval_count(self, obj):

        return sum([
            bool(obj.approved_by_1_id),
            bool(obj.approved_by_2_id),
            bool(obj.approved_by_3_id),
        ])


    def get_approval_progress(self, obj):

        return f"{self.get_approval_count(obj)}/3"


    def get_is_approved_by_me(self, obj):

        user = self.context.get("auth_user")

        if not user:
            return False

        return user.id in [
            obj.approved_by_1_id,
            obj.approved_by_2_id,
            obj.approved_by_3_id,
        ]


    def get_can_confirm(self, obj):

        user = self.context.get("auth_user")

        if not user:
            return False

        return (
            user.approval_status == "approved"
            and obj.status == "pending"
            and obj.ordered_by_id is None
        )


    def get_can_approve(self, obj):

        user = self.context.get("auth_user")

        if not user:
            return False

        if user.approval_status != "approved":
            return False

        if obj.status != "confirmed":
            return False

        if not obj.ordered_by_id:
            return False

        if self.get_approval_count(obj) >= 3:
            return False

        if self.get_is_approved_by_me(obj):
            return False

        return True


    def get_can_reject(self, obj):

        user = self.context.get("auth_user")

        if not user:
            return False

        if user.approval_status != "approved":
            return False

        if obj.status == "pending":
            return True

        if obj.status == "confirmed":
            return bool(obj.ordered_by_id)

        return False



class InternationalPurchaseOrderItemUpdateSerializer(serializers.ModelSerializer):

    id = serializers.IntegerField(
        required=False,
        min_value=1
    )

    class Meta:
        model = InternationalPurchaseOrderItem

        fields = [
            "id",
            "product_name",
            "color",
            "size",
            "total_pcs",
            "unit_price",
            "total_price",
            "image",
            "note",
            "created_at",
            "updated_at",
        ]

        read_only_fields = [
            "total_price",
            "created_at",
            "updated_at",
        ]


class InternationalPurchaseUpdateSerializer(InternationalPurchaseSerializer):

    items = InternationalPurchaseOrderItemUpdateSerializer(
        many=True,
        required=False
    )

    def validate_items(self, value):

        if not value:
            raise serializers.ValidationError(
                "At least one purchase order item is required."
            )

        existing_items = {}

        if self.instance:

            existing_items = {
                item.id: item
                for item in self.instance.items.all()
            }

        received_ids = set()

        for index, item in enumerate(value, start=1):

            item_id = item.get("id")
            existing_item = None

            if item_id is not None:

                if item_id not in existing_items:

                    raise serializers.ValidationError(
                        f"Item {index}: Invalid item ID {item_id}."
                    )

                if item_id in received_ids:

                    raise serializers.ValidationError(
                        f"Item {index}: Duplicate item ID."
                    )

                received_ids.add(item_id)

                existing_item = existing_items[item_id]

            quantity = item.get(
                "total_pcs",
                existing_item.total_pcs
                if existing_item else None
            )

            unit_price = item.get(
                "unit_price",
                existing_item.unit_price
                if existing_item else None
            )

            if quantity is None or quantity <= 0:

                raise serializers.ValidationError(
                    f"Item {index}: Quantity must be greater than zero."
                )

            if unit_price is None or unit_price < 0:

                raise serializers.ValidationError(
                    f"Item {index}: Enter a valid unit price."
                )

            total_price = quantity * unit_price

            if total_price > Decimal("9999999999.99"):

                raise serializers.ValidationError(
                    f"Item {index}: Total price exceeds the allowed limit."
                )

        return value

    @transaction.atomic
    def update(self, instance, validated_data):

        # Extract purchase items
        items_data = validated_data.pop("items", None)

        # Prevent status changes
        validated_data.pop("status", None)

        # Update purchase details
        for field, value in validated_data.items():

            setattr(instance, field, value)

        instance.save()

        # Update items only if provided
        if items_data is not None:

            existing_items = {
                item.id: item
                for item in instance.items.all()
            }

            updated_item_ids = []

            for item_data in items_data:

                item_id = item_data.pop("id", None)

                # Update existing item
                if item_id is not None:

                    item = existing_items.get(item_id)

                    if item is None:

                        raise serializers.ValidationError({
                            "items": f"Invalid item ID {item_id}"
                        })

                    for field, value in item_data.items():

                        setattr(item, field, value)

                    quantity = item.total_pcs or 0

                    unit_price = (
                        item.unit_price or Decimal("0.00")
                    )

                    item.total_price = (
                        quantity * unit_price
                    )

                    item.save()

                    updated_item_ids.append(item.id)

                # Create new item
                else:

                    quantity = item_data.get(
                        "total_pcs", 0
                    )

                    unit_price = item_data.get(
                        "unit_price", Decimal("0.00")
                    )

                    item_data["total_price"] = (
                        quantity * unit_price
                    )

                    new_item = (
                        InternationalPurchaseOrderItem
                        .objects.create(
                            international_purchase=instance,
                            **item_data
                        )
                    )

                    updated_item_ids.append(new_item.id)

            # Delete items removed from the purchase
            instance.items.exclude(
                id__in=updated_item_ids
            ).delete()

        # Clear prefetched cache
        if hasattr(instance, "_prefetched_objects_cache"):

            instance._prefetched_objects_cache = {}

        return instance


# customer data serializers
class CustomerShippingAddressSerializer(serializers.ModelSerializer):
    state_name = serializers.CharField(
        source="state.name",
        read_only=True,
        default=None
    )

    created_user_name = serializers.CharField(
        source="created_user.name",
        read_only=True,
        default=None
    )

    class Meta:
        model = Shipping
        fields = [
            "id",
            "created_user",
            "created_user_name",
            "customer",
            "name",
            "address",
            "zipcode",
            "city",
            "state",
            "state_name",
            "country",
            "phone",
            "alt_phone",
            "email",
        ]


class CustomerWithShippingAddressSerializer(serializers.ModelSerializer):

    state_name = serializers.CharField(
        source="state.name",
        read_only=True,
        default=None
    )

    manager_name = serializers.CharField(
        source="manager.name",
        read_only=True,
        default=None
    )

    # Get family ID from User model
    family = serializers.IntegerField(
        source="manager.family_id",
        read_only=True,
        default=None
    )

    # Get family name from User model
    family_name = serializers.CharField(
        source="manager.family.name",
        read_only=True,
        default=None
    )

    customer_type_name = serializers.CharField(
        source="customer_type.type_name",
        read_only=True,
        default=None
    )

    shipping_addresses = CustomerShippingAddressSerializer(
        source="shipping_set",
        many=True,
        read_only=True
    )

    shipping_address_count = serializers.SerializerMethodField()

    def get_shipping_address_count(self, obj):
        return len(obj.shipping_set.all())

    class Meta:
        model = Customers
        fields = [
            "id",
            "gst",
            "name",
            "manager",
            "manager_name",
            "phone",
            "alt_phone",
            "email",
            "address",
            "zip_code",
            "city",
            "state",
            "state_name",
            "comment",
            "created_at",
            "customer_status",
            "family",
            "family_name",
            "customer_type",
            "customer_type_name",
            "gst_confirm",
            "shipping_address_count",
            "shipping_addresses",
        ]