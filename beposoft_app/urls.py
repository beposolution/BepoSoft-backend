from django.urls import path
from .views import *

urlpatterns = [
    
    path('api/dashboard/', DashboardView.as_view(), name='dashboard'),

    path('api/register/', UserRegistrationAPIView.as_view(), name='user-registration'),
    path('api/login/', UserLoginAPIView.as_view(), name='user-login'),
    path('api/login/<str:token>/', TokenLoginAPIView.as_view(), name='token_login'),

    path('api/auth/status/', AuthStatusCheckView.as_view(), name='auth-status-check'),


    path('api/profile/',UserProfileData.as_view(),name="UserProfileData"),

    path("api/customer-types/", CustomerTypeView.as_view(), name="customer-type-list-create"),
    path("api/customer-types/<int:pk>/", CustomerTypeView.as_view(), name="customer-type-detail"),
    
    path('api/add/customer/', UserCustomerAddingView.as_view(), name='add-customer'),
    path('api/customers/', CustomerView.as_view(), name='customer-list'),
    path("api/customers/all/", CustomerWithoutPaginationView.as_view(), name="customers-all-without-pagination"),
    path('api/customers/division/<int:family_id>/', CustomerDivisionView.as_view(), name='customers-by-family'),
    path('api/staff/customers/', StaffBasedCustomers.as_view(), name='customer-list'),
    path('api/customer/update/<int:pk>/', CustomerUpdateView.as_view(), name='customer-update'),


    path('api/add/staff/',CreateUserView.as_view(),name="add-staff"), 
    path('api/add/staff2/',CreateUser2View.as_view(),name="add-staff2"), 
    path('api/staffs/',Users.as_view(),name="staffs"), 
    path('api/get/staffs/',StaffsGET.as_view(),name="staffs GET"), 
    path('api/staff/managers/',ManagerUsersView.as_view(),name="manager-users"), 
    path('api/users/family/<int:family_id>/', UsersByFamilyView.as_view(), name='users-by-family'),
    path('api/staff/orders/',StaffOrders.as_view(),name="staffs"),
    path('api/manager/customers/',ManagerUnderCustomer.as_view(),name="staffs"), 
    path('api/staff/update/<int:pk>/',UserDataUpdate.as_view(),name="staff-update"),


    path('api/add/family/',FamilyCreatView.as_view(),name="add-family"),  # completed 
    path('api/familys/',FamilyAllView.as_view(),name="familys"),  # completed
    path('api/family/orders/',FamilyBasedOrderGetView.as_view(),name="familys"),
    path('api/family/department/orders/',FamilyBasedBDOBDMOrderGetView.as_view()),
    path('api/family/bdm/bdo/orders/',BDOBDMFamilyBasedOrderGetView.as_view()),
    path('api/family/update/<int:pk>/',FamilyUpdateView.as_view(),name="family-update"),  # completed
    path('api/country/codes/', CountryCodeView.as_view(), name='country-code'),
    path('api/country/codes/<int:pk>/', CountryCodeDetailView.as_view(), name='country-code-detail'),


    path('api/add/product/',ProductCreateView.as_view(),name="add-product"), # completed
    path('api/products/',ProductListView.as_view(),name="products"), # completed
    path('api/all/products/',ListAllProducts.as_view()),
    path('api/all/products/get/',ListAllGETProducts.as_view()),
    path('api/product/update/<int:pk>/',ProductUpdateView.as_view(),name="product-update"),
    path('api/product/confirmation/<int:pk>/',ProductConfirmation.as_view(),name="product-confirmation"),
    path('api/approved/products/',ApprovedProductList.as_view()),
    path('api/disapproved/products/', DisapprovedProductList.as_view()),


    path('api/add/department/',DepartmentCreateView.as_view(),name="add-department"),  # completed
    path('api/departments/',DepartmentListView.as_view(),name="departments"), # completed
    path('api/department/update/<int:pk>/',DepartmentsUpdateView.as_view(),name="department-update"), # completed
    
    
    path ('api/image/delete/<int:pk>/',SingleProductImageView.as_view(),name="image-delete"),  # completed
    path('api/image/add/<int:pk>/',SingleProductImageCreateView.as_view(),name="images-add"),  # completed


    path('api/add/state/',StateCreateView.as_view(),name="add-state"),  # completed
    path('api/states/',StateListView.as_view(),name="states"), # completed
    path('api/state/update/<int:pk>/',StateUpdateView.as_view(),name="state-update"), # completed


    path('api/add/supervisor/',SupervisorCreateView.as_view(),name="add-supervisor"), # completed
    path('api/supervisors/',SuperviserListView.as_view(),name="supervisors"),# completed
    path('api/supervisor/update/<int:pk>/',SupervisorUpdateView.as_view(),name="supervisor-update"),# completed


    path('api/add/customer/address/<int:pk>/',ShippingCreateView.as_view(),name="add-customer-address"),# completed
    path('api/update/cutomer/address/<int:pk>/',CustomerShippingAddressUpdate.as_view(),name="address-update"), 
    path('api/address/get/<int:address_id>/',ShippingDetailView.as_view()),


    path('api/add/product/variant/',VariantProductCreate.as_view(),name="add-variant-product"),# completed
    path('api/products/<int:pk>/variants/', VariantProductsByProductView.as_view(), name='variant-products-by-product'), # completed
    


    path('api/add/product/attributes/',ProductAttributeCreate.as_view(),name="add-product-attributes"),
    path('api/product/attributes/',ProductAttributeListView.as_view(),name="product-attributes"),
    path('api/product/attribute/<int:pk>/delete/',ProductAttributeView.as_view(),name="delete-product-attributes"),


    path('api/add/product/attribute/values/',ProductAttributeCreateValue.as_view(),name="add-product-attribute-values"),
    path('api/product/attribute/<int:pk>/values/',ProductAttributeListValue.as_view(),name="product-attribute-values"),
    path('api/product/attribute/<int:pk>/update/',ProductAttributeValueUpdate.as_view(),name="product-attribute-update"),
    path('api/product/attribute/delete/<int:pk>/values/',ProductAttributeValueDelete.as_view(),name="delete-product-attribute-values"),


    path('api/order/create/', CreateOrder.as_view(), name='create-order'),
    path('api/order/create/new/', CreateOrder2.as_view(), name='create-order-new'),
    path('api/order/create/performa/', CreateOrder3.as_view(), name='create-order-performa'),
    path("api/reports/state/wise/bdo/", FamilyStateBDOReport.as_view()),
    path('api/orders/', OrderListView.as_view(), name='orders'),
    path("api/orders/my/family/", MyFamilyOrderListView.as_view(), name="my-family-orders"),
    path("api/orders/cycling/skating/", CyclingSkatingOrderListView.as_view()),
    path("api/orders/all/", OrderListWithoutPaginationView.as_view(), name="orders-all-without-pagination"),
    path('api/orders/today/', TodayOrderListView.as_view(), name='today-order-list'),
    path('api/my/orders/', MyOrderListView.as_view(), name='my-orders'),
    path('api/all/orders/', InvoiceListView.as_view(), name='all-invoices'),
    path('api/gst/orders/', GSTOrderListView.as_view(), name='gst'),
    path('api/gst/orders/report/', GSTOrderFilterListView.as_view(), name='gst-filter-report'),
    path('api/orders/<str:status_value>/', OrderListByStatusView.as_view(), name='orders-status'),
    path('api/order/dashboard/summary/', OrderSummaryDashboardView.as_view(), name='order-summary'),
    path('api/orders/summary/family/data/', FamilyOrderSummaryView.as_view(), name='family-order-summary'),
    path("api/family/orders/summary/without/bepocart/", FamilyOrderSummaryWithoutBepocartView.as_view(), name="family-order-summary-without-bepocart",),
    path('api/orders/family/wise/summary/', FamilyWiseOrderSummaryView.as_view(), name='family-wise-order-summary'),
    path('api/orders/hourly/summary/', OrderHourlySummaryView.as_view(), name='order-hourly-summary'),
    path('api/orders/hourly/family/<int:family_id>/', FamilyOrderHourlyDetailView.as_view(), name='family-order-hourly-detail'),
    path("api/orders/date/report/<str:start_date>/<str:end_date>/", OrderDateReportView.as_view(), name="order-date-report"),
    path('api/orders/parcel/service/data/', ParcelServiceGroupedView.as_view(), name="parcel-service-warehouse-data"),
    path('api/orders/update/<int:pk>/',OrderUpdateView.as_view()),
    path('api/order-item/create/', OrderItemCreateView.as_view(), name='order-item-create'),
    path('api/order/images/upload/', OrderImageUploadView.as_view(), name='order-image-upload'),
    path('api/order/images/<int:order_id>/', OrderImageView.as_view(), name='order-image'),
    path('api/order/images/delete/<int:image_id>/', DeleteOrderImageView.as_view(), name='delete-order-image'),
    path('api/order/payment/images/upload/', OrderPaymentImageUploadView.as_view(), name='order-image-upload'),
    path('api/order/payment/images/<int:order_id>/', OrderPaymentImageView.as_view(), name='order-image'),
    path('api/order/payment/images/delete/<int:image_id>/', DeleteOrderPaymentImageView.as_view(), name='delete-order-image'),
    # path('api/customer/update/<int:pk>/', CustomerUpdateView.as_view(), name='customer-update'),
    path('api/product-wise/report/', ProductWiseReportView.as_view(), name='product-wise-report'),
    path('api/product-wise/filter/report/', ProductWiseFilterReportView.as_view(), name='product-wise-report'),
    path('api/warehouse/order/create/', CreateWarehouseOrder.as_view(), name='create-warehouse-order'),
    path('api/warehouse/order/view/', WarehouseOrderView.as_view(), name='view-warehouse-order'),
    path('api/warehouse/order/get/view/', WarehouseOrderViewGET.as_view(), name='view-warehouse-order'),
    path('api/warehouse/order/view/<str:invoice>/', WarehouseOrderIDView.as_view(), name='view-warehouse-order-by-id'),
    path('api/warehouse/order/view/invo/<int:warehouse_id>/', WarehouseOrderByWarehouseView.as_view(), name='view-warehouse-order-id'),
    path('api/warehouse/order/update/<int:pk>/', WarehouseOrderUpdateView.as_view(), name='update-warehouse-order-id'),
    path('api/warehouse/order/item/update/<int:pk>/', WarehouseOrderItemUpdateView.as_view(), name='update-warehouse-order-item-id'),
    path("api/orders/tax/report/", OrderTaxReportView.as_view(), name="order-tax-report"),
    
    # locking and unlocking the delivery note
    path('api/orders/<int:order_id>/lock/', LockOrderView.as_view(), name='lock_order'),
    path("api/orders/unlock/<int:order_id>/", UnlockOrderView.as_view(), name="unlock_order"),
    
    path('api/order/<int:order_id>/items/', CustomerOrderItems.as_view(), name='order-items'),
    # path('api/order/status/update/<int:pk>/', CustomerOrderStatusUpdate.as_view(), name='status-update-order'),
    path('api/shipping/<int:pk>/order/',ShippingManagementView.as_view(),name = "shipping-management"),
    path('api/add/order/<int:pk>/product/',ExistedOrderAddProducts.as_view()),
    path('api/remove/order/<int:pk>/item/',RemoveExistsOrderItems.as_view()),
    path('api/shipping/status/history/', OrderStatusHistoryView.as_view()),
    path('api/shipping/status/history/summary/', OrderStatusHistorySummaryView.as_view()),
    

    path('api/staff/customers/',StaffCustomersView.as_view(),name="staff-customers"),
    path('api/cart/product/', Cart.as_view(), name='add-product-cart'),
    path('api/cart/product/excel/', CartFromExcel.as_view(), name='add-product-cart-from-excel'),
    path('api/cart/products/',StaffcartStoredProductsView.as_view()),
    path('api/cart/update/<int:pk>/',StaffDeleteCartProduct.as_view()),
    path('api/cart/delete/all/',StaffDeleteCartProductAll.as_view()),
    path('api/cart/price/',UpdateCartPricesView.as_view()),
    
    path('api/add/bank/',CreateBankAccountView.as_view()),
    path('api/banks/',BankView.as_view()),
    path('api/bank/view/<int:pk>/',BankAccountView.as_view()),
    path('api/company/data/',CreateCompnayDetailsView.as_view()),
    path("api/company/data/edit/<int:id>/", CompanyDetailsEditView.as_view()),


    path("api/add/bank/account/type/", BankAccountTypeView.as_view()),
    path("api/edit/bank/account/type/<int:pk>/", BankAccountTypeDetailView.as_view()),    
    
    
    path('api/payment/<int:pk>/reciept/',CreateReceiptAgainstInvoice.as_view()),
    path('api/customer/<int:pk>/ledger/',CustomerOrderLedgerdata.as_view()),
    path('api/recieptsupdate/get/<int:id>/',ReceiptViewbyId.as_view()),
    path('api/advancereceipt/',CreateAdvanceReceipt.as_view()),
    path('api/bank-receipts/', BankReceiptListCreateView.as_view()),
    path('api/allreceipts/view/', AllReceiptsView.as_view()),
    path('api/advancereceipt/view/', AdvanceReceiptListView.as_view()),
    path('api/bankreceipt/view/', BankReceiptListView.as_view()),
    path('api/orderreceipt/view/', OrderReceiptListView.as_view()),
    path('api/orderreceipt/view/get/', OrderReceiptListGETView.as_view()),
    path('api/advancereceipt/view/<int:pk>/', AdvanceReceiptDetailView.as_view(), name='advance-receipt-detail'),
    path('api/bankreceipt/view/<int:pk>/', BankReceiptDetailView.as_view(), name='bank-receipt-detail'),
    path('api/orderreceipt/view/<int:pk>/', OrderReceiptDetailView.as_view(), name='order-receipt-detail'),
    path('api/refund/receipts/', RefundReceiptView.as_view()),
    path('api/refund/receipts/<int:pk>/', RefundReceiptDetailView.as_view()),
    path("api/advance/transfer/create/", AdvanceAmountTransferListCreateView.as_view(), name="advance-transfer-list-create"),
    path("api/advance/transfer/update/<int:pk>/", AdvanceAmountTransferDetailView.as_view(), name="advance-transfer-detail"),
    path("api/advance/transfer/<int:transfer_id>/edit-request/", AdvanceTransferEditAccessRequestView.as_view(), name="advance-transfer-edit-request"),
    path("api/advance/transfer/edit-requests/", AdvanceTransferEditRequestListView.as_view(), name="advance-transfer-edit-request-list"),
    path("api/advance/transfer/edit-request/<int:request_id>/reject/",AdvanceTransferEditRequestRejectView.as_view(), name="advance-transfer-edit-request-reject"),
    path("api/advance/transfer/edit-request/<int:request_id>/approve/", AdvanceTransferEditRequestApproveView.as_view(), name="advance-transfer-edit-request-approve"),
    path("api/advance/transfer/<int:transfer_id>/edit-access/", AdvanceTransferEditAccessStatusView.as_view(), name="advance-transfer-edit-access-status"),
    path("api/advance/transfer/image/<int:image_id>/",AdvanceAmountTransferImageDeleteView.as_view(), name="advance-transfer-image-delete"),
    path('api/commission/receipts/add/', CommissionReceiptListCreateView.as_view(), name='commission-receipt-list-create'),
    path('api/commission/receipts/edit/<int:pk>/', CommissionReceiptDetailView.as_view(), name='commission-receipt-detail'),
    
    
    path('api/perfoma/invoice/create/',CreatePerfomaInvoice.as_view()),
    path('api/perfoma/invoices/',PerfomaInvoiceListView.as_view()),
    path('api/perfoma/invoice/status/update/<int:pk>/', PerfomaInvoiceStatusUpdateView.as_view()),
    path('api/perfoma/invoices/status/filter/', PerfomaInvoiceStatusFilterView.as_view()),
    path('api/perfoma/invoices/new/',PerfomaInvoiceListViewNew.as_view()),
    path('api/perfoma/invoices/with/payment/slips/', PerfomaInvoiceWithPaymentSlipsView.as_view()),
    path('api/perfoma/<str:invoice>/invoice/',PerfomaInvoiceDetailView.as_view()),
    path('api/performa/invoice/staff/',PerformaOrderStaff.as_view()),
    path('api/performa/invoice/staff/new/',PerformaOrderStaffNew.as_view()),
    path('performainvoice/<str:invoice_number>/', GeneratePerformaInvoice, name='generate_invoice'),

    path('api/perfoma/order/<int:order_id>/item/<int:item_id>/delete/', PerfomaInvoiceOrderItemDeleteView.as_view()),
    path('api/perfoma/order/<int:order_id>/item/<int:item_id>/update/', PerfomaInvoiceOrderItemUpdateView.as_view()),
    path('api/perfoma/order/<int:pk>/update/', PerfomaInvoiceOrderUpdateView.as_view()),
    path('api/perfoma/order/<int:order_id>/item/add/', PerfomaInvoiceOrderItemAddView.as_view()),
    path('api/perfoma/payment/slips/upload/', PerformaPaymentSlipAdd.as_view()),
    path('api/perfoma/payment/slips/<int:proforma_id>/', PerformaPaymentSlipView.as_view()),
    
    
    path('api/warehouse/data/',WarehouseDataView.as_view()),
    path('api/warehouse/detail/<int:pk>/',WarehouseDetailView.as_view()),
    path('api/warehouse/box/detail/',DailyGoodsView.as_view()),
    path('api/pagenated/warehouse/box/detail/',PagenatedDailyGoodsView.as_view()),
    path('api/warehousedata/<str:date>/',DailyGoodsBydate.as_view()),
    path('api/warehouse/get/',WarehouseListView.as_view()),
    path('api/warehouse/get/summary/', WarehouseSummaryView.as_view()),
    path('api/warehousesdataget/<str:shipped_date>/', WarehouseListViewbyDate.as_view(), name='warehouse-list'),
    path("api/category/wise/product/count/date/<str:date>/", CategoryWiseProductCountDateView.as_view()),
    path('warehouse/update-checked-by/<str:shipped_date>/', WarehouseUpdateCheckedByView.as_view(), name='update-checked-by'),
    path('api/orders/monthly/<int:year>/<int:month>/', OrderListByMonthView.as_view(), name='orders-by-month'),
    path('api/orders/status/count/', OrderStatusCount.as_view(), name='orders-count-status'),
    path('api/my/order/summary/', MyOrderSummaryView.as_view()),


    path('api/grv/data/',GRVaddView.as_view()),
    path('api/get/grv/data/',GRVGETView.as_view()),
    path('api/grv/cycling/skating/', CyclingSkatingGRVGETView.as_view()),
    path('api/my/grv/data/', MyGRVGETView.as_view()),
    path('api/getgrv/<int:pk>',GRVGetViewById.as_view()),
    path('api/grv/update/<int:pk>/',GRVUpdateView.as_view()),
    

    path('api/expense/add/',ExpensAddView.as_view()),
    path('api/expense/get/data/',ExpensAddGETView.as_view()),
    path('api/expense/get/data/filter/', ExpenseFilteredGETView.as_view()),
    path("api/dashboard/expense/summary/", ExpenseDashboardSummaryView.as_view()),
    path('api/expense/get/<int:pk>/',ExpenseUpdate.as_view()),
    path('api/expense/addexpectemi/',ExpensAddViewExpectEmi.as_view()),
    path('api/assest/',ExpensAddAssestView.as_view()),
    path('api/asset/update/<int:pk>/',ExpensAddAssestView.as_view()),
    path('api/expense/addexpectemiupdate/<int:pk>/',ExpensAddViewExpectEmiUpdate.as_view()),
    path("api/get/expense/<int:id>/", ExpenseDetailView.as_view(), name="expense-detail"),

    path('api/product/date/wise/report/', ProductDateWiseReportView.as_view(), name='product_date_wise_report'),

    path('api/salesreport/',SalesReportView.as_view()),
    path('api/invoice/report/<str:date>/',InvoiceReportView.as_view()),

    path('api/bills/<str:date>/<int:pk>/',BillsView.as_view()),
    path('api/credit/sales/',CreditSalesReportView.as_view()),
    
    path('api/credit/bills/<str:date>/',CreditBillsView.as_view()),
    path('api/COD/sales/',CODSalesReportView.as_view()),
    path('api/COD/bills/<str:date>/',CODBillsView.as_view()),
    path('api/state/wise/report/',StatewiseSalesReport.as_view()),
    path('api/stateorder/detail/<int:state_id>/',StateOrderDetailsView.as_view()),

    path('api/deliverylist/report/<str:date>/',DeliveryListView.as_view()),
    path('api/sold/products/',ProductSalesReportView.as_view()),
    path("api/category/wise/product/count/", CategoryWiseProductCountView.as_view(), name="category-wise-product-count"),
    path('api/counts/product/category/wise/', ProductCountByCategoryView.as_view()),
    
    path('api/product/stock/report/',ProductStockReportView.as_view()),
    path('api/finance-report/',FinancereportAPIView.as_view()),
    path('api/finance/report/bank/account/type/',BankAccountTypeReportView.as_view()),
    path('api/receipts/get/',AllpaymentReceiptsView.as_view()),
    path('api/internal/transfers/', InternalTransferView.as_view(), name='internal_transfers'),
    path('api/internal/transfers/get/', InternalTransferGETView.as_view(), name='internal_transfers_get'),
    path('api/internal/transfers/<int:id>/', InternalTransferByIdView.as_view(), name='internal_transfer_by_id'),
    path('api/cod/transfers/', CODTransferView.as_view(), name='cod_transfers'),
    path('api/get/cod/transfers/', CODTransferGETView.as_view(), name='cod_transfers_get'),
    path('api/cod/transfers/<int:id>/', CODTransferByIdView.as_view(), name='cod_transfer_by_id'),

    
    
    path('api/parcal/service/',ParcalServiceView.as_view()),
    path('api/parcal/<int:pk>/service/',EditParcalService.as_view()),
    path('api/bulk/upload/products/',ProductBulkUploadAPIView.as_view()),
    path('api/bulk/upload/orders/',OrderBulkUploadAPIView.as_view()),
    path('api/bulk/upload/customers/',CustomerUploadView.as_view()),
    path('invoice/<int:pk>/', GenerateInvoice, name='generate_invoice'),
    path('deliverynote/<int:order_id>/', Deliverynote, name='delivery_note'),
    path('warehouse/deliverynote/<int:order_id>/', warehouse_delivery_note, name='delivery_note'),
    path('shippinglabel/<int:order_id>/',generate_shipping_label,name="generate_shipping_label"),
    path("api/order/box/count/<int:order_id>/cod/split/", UpdateOrderCODSplitView.as_view(), name="order-cod-split-update"),


    path('api/rack/add/',RackDetailsView.as_view()),
    path('api/rack/add/<int:pk>/', RackDetailByIdView.as_view(), name='rack-detail-by-id'),
    path('api/product/category/add/', ProductCategoryView.as_view()),
    path('api/warehouse/add/',WarehouseAddView.as_view()),
    path('api/warehouse/update/<int:pk>/',WarehouseGetView.as_view()),
    path('api/warehouse/products/<int:warehouse_id>/',ProductByWarehouseView.as_view()),
    path('api/warehouse/products/gets/<int:warehouse_id>/',GETProductByWarehouseView.as_view()),
    path('api/warehouse/products/<int:warehouse_id>/get/',ProductByWarehouseGETView.as_view()),
    path('api/product/<int:product_id>/locked-invoices/', LockedStockInvoicesView.as_view()),
    path('api/warehouse/orders/<int:warehouse_id>/',WareHouseOrdersView.as_view()),

   
    path('api/attendance/',AttendanceView.as_view()),
    path('api/attendance/update/<int:pk>/', AttendanceUpdateAPIView.as_view(), name='attendance_update'),
    path('api/attendance/report/all/', AllStaffAttendanceReportAPIView.as_view(), name='all_staff_attendance_report'),
    path('api/attendance/absence/<int:staff_id>/', StaffAttendanceAbsenceAPIView.as_view(), name='attendance_absence'),


    
    path('api/sendtrackingid/', SendShippingIDView.as_view(), name='send-shipping-id'),

    path('api/call-log/create/<int:created_by_id>/', CallLogDataView.as_view(), name='calllog-create'),
    path('api/call-log/view/', CallLogView.as_view(), name='calllog-view'),
    
    path('api/datalog/create/', DataLogCreateView.as_view(), name='datalog-create'),
    path('api/datalog/delete/', DeleteOldDataLogsView.as_view(), name='datalog-create'),
    path('api/datalog/', DataLogListView.as_view(), name='datalog-list'),

    path('api/districts/add/', DistrictView.as_view(), name='add-districts'),
    path('api/districts/update/<int:id>/', DistrictDetailView.as_view(), name='update-districts'),

    
    path("api/contact/info/", ContactInfoCreateView.as_view(), name="contact-info-create"),
    path("api/contact/info/<int:pk>/", ContactInfoUpdateView.as_view(), name="contact-info-update"),
    path("api/contact/info/staff/<int:created_by>/", ContactInfoByStaffView.as_view(), name="staff-contact-info-update"),
    path("api/call/report/", CallReportCreateView.as_view(), name="call-report-create"),
    path('api/call/report/staff/summary/', StaffCallSummaryView.as_view(), name='staff-call-summary'),
    path('api/call/report/state/summary/', StateWiseCallSummaryView.as_view(), name='call-report-state-summary'),
    path("api/call/report/<int:pk>/", CallReportUpdateView.as_view(), name="call-report-update"),
    path('api/call/report/date/<str:date>/', CallReportByDateView.as_view(), name='call-report-by-date'),
    path('api/call/report/staff/<int:created_by>/', CallReportByStaffView.as_view(), name='call-report-by-staff'),
    path('api/call/report/state/<int:state_id>/', CallReportByStateView.as_view(), name='call-report-by-state'),
    path('api/call/report/filter/', CallReportFilterView.as_view(), name='call-report-filter'),
    path('api/call/report/summary/', CallReportSummaryView.as_view(), name='call-report-summary'),
    path('api/call/reports/family-wise-call/report/', FamilyWiseCallReportView.as_view()),
    path('api/call/reports/family/<int:family_id>/user-wise-call/report/<str:from_date>/<str:to_date>/',FamilyUserWiseCallReportView.as_view()),


    path('api/staff/custom/order/update/', StaffOrderUpdateView.as_view()),
    path('api/staff/custom/order/update/<int:pk>/', StaffOrderUpdateDetailView.as_view()),
    path('api/customers/manager/<int:manager_id>/', CustomerByManagerView.as_view()),

    path('api/questionnaires/', QuestionnaireView.as_view(), name='questionnaire_view'),
    path('api/questionnaires/<int:pk>/', QuestionnaireDetailView.as_view(), name='questionnaire_detail_update'),
    path('api/answers/', AnswersView.as_view(), name='answers_list_create'),
    path('api/answers/<int:pk>/', AnswersDetailView.as_view(), name='answers_detail_update'),
    path("api/questionnaires/family/<int:family_id>/", QuestionnaireByFamilyView.as_view(),name="questionnaires-by-family"),
    path("api/answers/family/<int:family_id>/", AnswersByFamilyView.as_view(),name="answers-by-family"),

    path("api/daily/sales/report/add/", DailySalesReportView.as_view()),
    path("api/daily/sales/report/update/<int:pk>/", DailySalesReportUpdateView.as_view()),
    path("api/daily/sales/report/all/", DailySalesReportAllView.as_view()),
    path("api/daily/sales/report/my/", MyDailySalesReportView.as_view()),
    path("api/daily/sales/report/all/users/", AllUsersDailySalesReportView.as_view()),
    path("api/monthly/category/report/", LoggedUserMonthlyCategoryReportView.as_view()),
    path("api/monthly/category/report/all/", AllUsersMonthlyCategoryReportView.as_view()),
    path("api/monthly/sales/report/bdm/bdo/", BDMBDODailySalesAddReportView.as_view()),
    path("api/monthly/sales/report/bdm/bdo/all/", BDMBDODailySalesReportView.as_view()),
    path("api/monthly/sales/report/bdm/bdo/update/<int:id>/", BDMBDOReportDetailView.as_view()),
    path('api/sales/analysis/add/', SalesAnalysisListCreateView.as_view(), name='sales-analysis-list-create'),
    path('api/sales/analysis/edit/<int:pk>/', SalesAnalysisDetailView.as_view(), name='sales-analysis-detail'),
    path('api/sales/analysis/all/', SalesAnalysisListView.as_view(), name='sales-analysis-all'),
    path('api/sales/analysis/family/<int:family_id>/', SalesAnalysisByFamilyView.as_view(), name='sales-analysis-by-family'),
    path('api/bdm/order/analysis/add/', BDMOrderAnalysisView.as_view(), name='bdm-order-analysis'),
    path('api/bdm/order/analysis/edit/<int:pk>/', BDMOrderAnalysisDetailView.as_view(), name='bdm-order-analysis-detail'),
    path('api/bdm/order/analysis/staff/filter/', BDMOrderAnalysisStaffFilterView.as_view(), name='bdm-order-analysis-staff-filter'),
    path('api/bdm/order/selection/add/', BdmOrderSelectionView.as_view(), name='bdm-order-selection'),
    path('api/bdm/order/selection/edit/<int:pk>/', BdmOrderSelectionDetailView.as_view(), name='bdm-order-selection-detail'),
    path('api/bdm/daily/created/report/', BdmDailyOverCreatedReportView.as_view(), name='bdm-daily-overall-report'),
    path('api/bdm/daily/overall/report/', BdmDailyOverallReportView.as_view(), name='bdm-daily-overall-report'),

    path('api/sales/teams/add/', SalesTeamListCreateView.as_view(), name='sales-team-list-create'),
    path('api/sales/teams/edit/<int:pk>/', SalesTeamDetailUpdateView.as_view(), name='sales-team-detail-update'),
    path('api/sales/team/members/add/', SalesTeamMemberListCreateView.as_view(), name='sales-team-member-list-create'),
    path('api/sales/team/members/edit/<int:pk>/', SalesTeamMemberDetailUpdateView.as_view(), name='sales-team-member-detail-update'),
    path('api/my/sales/team/', MySalesTeamView.as_view(), name='my-sales-team'),
    path('api/my/sales/team/memberships/', MySimpleTeamMembershipView.as_view(), name='my-team-memberships'),
    path('api/sales/team/daily/report/add/', SalesTeamDailyReportView.as_view(), name='sales-team-daily-report'),
    path('api/sales/team/daily/report/edit/<int:pk>/', SalesTeamDailyReportDetailView.as_view(), name='sales-team-daily-report-detail'),
    path('api/sales/team/daily/report/all/', SalesTeamDailyReportAllView.as_view(), name='sales-team-daily-report-all'),
    path('api/sales/team/member/daily/report/add/', SalesTeamMemberDailyReportView.as_view(), name='sales-team-member-daily-report'),
    path('api/sales/team/member/daily/report/edit/<int:pk>/', SalesTeamMemberDailyReportDetailView.as_view(), name='sales-team-member-daily-report-detail'),
    path('api/sales/team/member/daily/report/all/', SalesTeamMemberDailyReportAllView.as_view(), name='sales-team-member-daily-report-all'),
    path('api/sales/team/division/daily/report/all/<int:family_id>/', SalesTeamMemberDailyReportByFamilyView.as_view(), name='sales-team-member-daily-report-by-family'),
    path('api/sales/team/<int:team_id>/members/list/', SalesTeamMembersByTeamView.as_view(), name='sales-team-members-by-team'),
    path('api/sales/team/summary/report/', SalesTeamSummaryReportView.as_view(), name='sales-team-summary-report'),
    path("api/sales/team/cd/report/", SalesTeamCDReportView.as_view(), name="sales-team-cd-report"),
    path('api/sales/team/member/daily/report/status/<int:pk>/', SalesTeamMemberDailyReportStatusUpdateView.as_view(), name='sales-team-member-daily-report-status-update'),
    path("api/family/analysis/summary/", FamilyAnalysisSummaryView.as_view(), name="family-analysis-summary"),
    path("api/family/analysis/staff/summary/<int:family_id>/", FamilyStaffAnalysisSummaryView.as_view(), name="family-staff-analysis-summary"),
    path("api/family/summary/team/", FullHierarchySummaryView.as_view()),
    path("api/family/detailed/summary/<int:family_id>/", FamilyDetailedSummaryView.as_view()),
    path("api/team/detailed/summary/<int:team_id>/", TeamDetailedSummaryView.as_view()),
    path('api/my/sales/team/detailed/summary/', MyTeamDetailedSummaryView.as_view(), name='my-sales-team-detailed-summary'),


    path("api/currency/add/", CurrencyListCreateView.as_view()),
    path("api/currency/edit/<int:currency_id>/", CurrencyDetailView.as_view()),
    path("api/product/sellers/details/add/", ProductSellerDetailsView.as_view()),
    path("api/product/sellers/details/edit/<int:id>/", ProductSellerDetailsByIdView.as_view()),
    path("api/product/seller/invoice/create/", CreateProductSellerInvoice.as_view()),
    path("api/product/seller/invoices/", ProductSellerInvoiceListView.as_view()),
    path("api/product/seller/cart/", ProductSellerCartView.as_view()),
    path("api/product/seller/invoice/<int:invoice_id>/", ProductSellerInvoiceDetailView.as_view()),
    path("api/product/seller/cart/update/<int:id>/", ProductSellerCartUpdateView.as_view()),
    path("api/product/seller/cart/delete/<int:id>/", ProductSellerCartDeleteView.as_view()),
    path("api/product/seller/invoice/print/<int:invoice_id>/", PrintSellerInvoiceView.as_view()),
    path("api/product/seller/invoice/item/delete/<int:item_id>/", ProductSellerInvoiceItemDeleteView.as_view()),
    path("api/product/seller/invoice/item/add/", ProductSellerInvoiceItemAddView.as_view()),

    path('api/employee/exit/add/', EmployeeExitCreateListView.as_view(), name='employee-exit-create-list'),
    path('api/employee/exit/edit/<int:pk>/', EmployeeExitDetailView.as_view(), name='employee-exit-detail'),

    path('api/beposoft/summary/', BeposoftSummaryAPIView.as_view()),


    path("api/product/stock/excel/export/<int:warehouse_id>/<str:from_date>/<str:to_date>/",ProductStockExcelExportView.as_view()),
    path("api/order/items/excel/export/<int:warehouse_id>/<str:from_date>/<str:to_date>/",OrderItemExcelExportView.as_view()),
    path("api/shipping/address/excel/export/<int:warehouse_id>/<str:from_date>/<str:to_date>/",ShippingAddressExcelExportView.as_view()),


    path("api/employee/leaves/", EmployeeLeaveOwnView.as_view()),
    path("api/employee/leaves/all/", EmployeeLeaveAllView.as_view()),
    path("api/employee/leaves/manager/<int:manager_id>/", EmployeeLeaveByManagerView.as_view()),
    path("api/employee/leaves/edit/<int:id>/", EmployeeLeaveDetailView.as_view()),
    path("api/employee/leaves/manager/", ManagerLeaveApplicationsView.as_view()),


    path("api/staff/attendance/teams/", StaffAttendanceTeamView.as_view()),
    path("api/staff/attendance/teams/edit/<int:pk>/", StaffAttendanceTeamDetailView.as_view()),
    path("api/staff/attendance/team/members/", StaffAttendanceTeamMembersView.as_view()),
    path("api/staff/attendance/team/members/edit/<int:pk>/", StaffAttendanceTeamMembersDetailView.as_view()),
    path("api/staff/attendance/", StaffAttendanceView.as_view()),
    path("api/staff/attendance/edit/<int:pk>/", StaffAttendanceDetailView.as_view()),
    path("api/staff/attendance/my/team/", MyTeamStaffAttendanceView.as_view()),
    path("api/staff/attendance/team/wise/count/", StaffAttendanceTeamWiseCountView.as_view()),
    path("api/staff/attendance/my/team/details/", MyAttendanceTeamDetailsView.as_view()),
    path("api/staff/attendance/team/members/<int:team_id>/", StaffAttendanceTeamMembersByTeamView.as_view()),
    path("api/staff/attendance/sales/data/", SalesDepartmentAttendanceDataView.as_view()),
    path("api/staff/attendance/my/details/", MyStaffAttendanceDetailsView.as_view()),


    path("api/grv/family/payment/summary/", GRVFamilyPaymentSummaryView.as_view()),
    path("api/grv/family/payment/summary/without/bepocart/", GRVFamilyPaymentSummaryWithoutBepocartView.as_view(), name="grv-family-payment-summary-without-bepocart"),
    path("api/warehouse/product/amount/summary/", WarehouseDateWiseProductAmountView.as_view(), name="warehouse-product-amount-summary"),

    path('api/products/main/category/wise/summary/', MainCategoryWiseProductSummaryAPIView.as_view(), name='main-category-wise-product-summary'),

    path("api/main/categories/add/", MainCategoryListCreateView.as_view(), name="main-category-list-create"),
    path("api/main/categories/edit/<int:pk>/", MainCategoryDetailView.as_view(), name="main-category-detail"),

    # orders data new api's
    path("api/orders/family/date/summary/<str:start_date>/<str:end_date>/", FamilyWiseOrderDateRangeSummaryView.as_view()),
    path("api/orders/family/<int:family_id>/staff/summary/<str:start_date>/<str:end_date>/", FamilyStaffWiseOrderDateRangeSummaryView.as_view()),
    path("api/orders/staff/<int:staff_id>/summary/<str:start_date>/<str:end_date>/", StaffOrderDateRangeDetailView.as_view()),

    # local purchase
    path("api/lpo/", MyLocalPurchaseOrderView.as_view()),
    path("api/lpo/edit/<int:pk>/", LocalPurchaseOrderDetailView.as_view()),
    path("api/lpo/status/<int:pk>/", UpdateLPOStatusView.as_view()),
    path("api/lpo/all/", AllLocalPurchaseOrderView.as_view()),
    path("api/lpo/invoice/<int:pk>/", GenerateLPOInvoice.as_view()),

    # internal purchase
    path("api/international/purchase/", InternationalPurchaseView.as_view()),
    path("api/international/purchase/filter/", InternationalPurchaseFilterView.as_view()),
    path("api/international/purchase/<int:pk>/confirm/", InternationalPurchaseConfirmView.as_view()),
    path("api/international/purchase/<int:pk>/approve/", InternationalPurchaseApprovalView.as_view()),
    path("api/international/purchase/<int:pk>/item/", InternationalPurchaseDetailView.as_view()),
    path("api/international/purchase/<str:invoice_number>/", GenerateInternationalPurchaseOrder),

    path("api/vehicles/", VehicleView.as_view()),
    path("api/vehicles/<int:pk>/", VehicleDetailView.as_view()),
    path("api/vehicle/km/entry/", VehicleKMEntryView.as_view()),
    path("api/vehicle/km/entry/single/", VehicleSingleKMData.as_view()),
    path("api/vehicle/km/entry/<int:pk>/", VehicleKMEntryDetailView.as_view()),
    path("api/vehicle/service/history/", VehicleServiceHistoryView.as_view()),
    path("api/vehicle/service/history/edit/<int:pk>/", VehicleServiceHistoryDetailView.as_view()),

    # reck reports
    path("api/reports/rack/wise/products/", RackWiseProductOrderReportView.as_view()),

    # comparison api
    path("api/orders/comparison/report/", OrderComparisonReportView.as_view()),

    path("api/products/rack/usability/<str:usability>/", ProductRackUsabilityReportView.as_view(), name="product-rack-usability-report"),
    path("api/orders/shipping/product/count/", ShippingOrdersWithProductCountView.as_view(), name="shipping-orders-product-count"),

    # point system
    path("api/product/point/system/", ProductPointSystemView.as_view()),
    path("api/product/point/system/edit/<int:pk>/", ProductPointSystemDetailView.as_view()),
    path("api/sales/point/ranking/", SalesPointRankingView.as_view()),
    path("api/sales/point/team/ranking/", SalesTeamPointRankingView.as_view()),

    # salary api
    path("api/staff/salary/", StaffSalaryView.as_view()),
    path("api/staff/salary/edit/<int:pk>/", StaffSalaryEditView.as_view()),
    path("api/staff/salary/update/<int:pk>/", StaffSalaryDetailView.as_view()),
    path("api/staff/salary/increment/edit/<int:pk>/", StaffSalaryIncrementEditView.as_view()),
    path("api/staff/salary/calculate/", StaffMonthlySalaryCalculationView.as_view()),
    path("api/staff/monthly/salary/", StaffMonthlySalaryView.as_view()),
    path("api/staff/monthly/salary/<int:pk>/", StaffMonthlySalaryDetailView.as_view()),
    path("api/staff/my/monthly/salary/", MyMonthlySalaryView.as_view()),

    # company-wise banking
    path('api/finance/report/company/wise/<int:company_id>/', CompanyWiseFinanceReportAPIView.as_view()),
    path('api/finance/report/company/all/', AllCompanyFinanceReportAPIView.as_view()),

    # family wise state sales report
    path("api/reports/state/wise/sales/", StateWiseSalesReportView.as_view()),

    # customer data complete report view
    path("api/customer/complete/report/", CustomerCompleteReportView.as_view()),

    # BDM, BDO, ASD & SD full report view
    path("api/staff/complete/report/", StaffCompleteReportView.as_view()),

    # new full report
    path("api/reports/sales/all-in-one/", AllInOneSalesReportView.as_view()),

    # date wise grv report
    path("api/daily/return/summary/", DailyReturnSummaryView.as_view()),

    # customer data
    path("api/customers/shipping/addresses/", CustomerWithShippingAddressView.as_view()),

    # BDM Territory-wise Sales Report GET API
    path("api/reports/bdm/territory/sales/", BDMTerritorySalesReportView.as_view()),

    # mail box
    path("api/internal/mails/", InternalMailView.as_view(), name="internal-mails"),
    path("api/internal/mails/<int:pk>/", InternalMailDetailView.as_view(), name="internal-mail-detail"),
    path("api/internal/mails/<int:pk>/reply/", InternalMailReplyView.as_view(), name="internal-mail-reply"),
    path("api/internal/mails/<int:pk>/read/status/", InternalMailReadStatusView.as_view(), name="internal-mail-read-status"),
]

